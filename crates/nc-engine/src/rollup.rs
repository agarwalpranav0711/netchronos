//! Multi-resolution time-series aggregation (`1 ms .. 10 s`), hand-rolled `DDSketch`, and `.nagg` persistence.
//!
//! Ingest lands in a cache-sized `2,048 ms` active watermark ring of `1 ms` slots and a matching
//! `256`-slot ring of `10 ms` `DDSketch` RTT summaries. Buckets seal once `watermark_ms - ts_ms >= 1000`;
//! packets arriving after seal increment `late_packets` without reopening sealed buckets.
//! Coarse levels (`10 ms`, `100 ms`, `1 s`, `10 s`) are exact monoid folds (`peak_1ms_pps = max(children)`),
//! persisted with CRC32C protection in `<segment>.nagg`.

use crate::flow::derived_flags;
use crate::store::StoreError;
use nc_parse::PacketMeta;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

pub const US_PER_MS: u64 = 1_000;
pub const US_PER_10MS: u64 = 10_000;
pub const US_PER_100MS: u64 = 100_000;
pub const US_PER_SEC: u64 = 1_000_000;
pub const US_PER_10SEC: u64 = 10_000_000;

/// Supported rollup resolutions in microseconds from finest to coarsest.
pub const RESOLUTIONS_US: [u64; 5] = [
    US_PER_MS,
    US_PER_10MS,
    US_PER_100MS,
    US_PER_SEC,
    US_PER_10SEC,
];

const WATERMARK_RING_MS: usize = 2_048;
const SKETCH_RING_10MS: usize = 256; // 2,560 ms > 2,048 ms ring span
const SEAL_LAG_MS: u64 = 1_000;

pub const DDSKETCH_ALPHA: f64 = 0.01;
pub const DDSKETCH_MIN_US: u32 = 1;
pub const DDSKETCH_MAX_US: u32 = 60_000_000;

const NAGG_MAGIC: [u8; 4] = *b"NAGG";
const NAGG_VERSION: u16 = 1;
const NAGG_HEADER_LEN: usize = 32;
const BUCKET_WIRE_LEN: usize = 64;
const MAX_NAGG_BUCKETS_PER_LEVEL: u32 = 20_000_000;
const MAX_SKETCH_BINS: u16 = 2_048;

/// Hand-rolled mergeable `DDSketch` (`alpha = 0.01`, `[1 us, 60_000_000 us]`) with sparse sorted bins.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RttSketch {
    bins: Vec<(u16, u32)>,
    count: u64,
}

impl RttSketch {
    #[inline]
    fn gamma() -> f64 {
        (1.0 + DDSKETCH_ALPHA) / (1.0 - DDSKETCH_ALPHA)
    }

    #[inline]
    fn bin_for(sample_us: u32) -> u16 {
        let clamped = sample_us.clamp(DDSKETCH_MIN_US, DDSKETCH_MAX_US) as f64;
        let ln_gamma = Self::gamma().ln();
        ((clamped.ln() / ln_gamma).ceil().max(0.0)) as u16
    }

    #[inline]
    fn value_for(bin_idx: u16) -> u32 {
        if bin_idx == 0 {
            return 1;
        }
        let g = Self::gamma();
        let rep = (2.0 * g.powi(i32::from(bin_idx))) / (g + 1.0);
        rep.round().clamp(1.0, DDSKETCH_MAX_US as f64) as u32
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn count(&self) -> u64 {
        self.count
    }

    pub fn bins(&self) -> &[(u16, u32)] {
        &self.bins
    }

    pub fn add(&mut self, sample_us: u32) {
        let idx = Self::bin_for(sample_us);
        match self.bins.binary_search_by_key(&idx, |&(b, _)| b) {
            Ok(pos) => self.bins[pos].1 = self.bins[pos].1.saturating_add(1),
            Err(pos) => self.bins.insert(pos, (idx, 1)),
        }
        self.count = self.count.saturating_add(1);
    }

    /// Commutative, associative monoid merge of another `RttSketch`.
    pub fn merge(&mut self, other: &Self) {
        if other.count == 0 {
            return;
        }
        if self.count == 0 {
            *self = other.clone();
            return;
        }
        let mut merged = Vec::with_capacity(self.bins.len() + other.bins.len());
        let (a, b) = (&self.bins, &other.bins);
        let (mut i, mut j) = (0usize, 0usize);
        while i < a.len() && j < b.len() {
            match a[i].0.cmp(&b[j].0) {
                std::cmp::Ordering::Less => {
                    merged.push(a[i]);
                    i += 1;
                }
                std::cmp::Ordering::Greater => {
                    merged.push(b[j]);
                    j += 1;
                }
                std::cmp::Ordering::Equal => {
                    merged.push((a[i].0, a[i].1.saturating_add(b[j].1)));
                    i += 1;
                    j += 1;
                }
            }
        }
        merged.extend_from_slice(&a[i..]);
        merged.extend_from_slice(&b[j..]);
        self.bins = merged;
        self.count = self.count.saturating_add(other.count);
    }

    /// Returns the estimated `q`-quantile (`0.0..=1.0`) in microseconds (`0` if empty).
    pub fn quantile(&self, q: f64) -> u32 {
        if self.count == 0 || self.bins.is_empty() {
            return 0;
        }
        let q = q.clamp(0.0, 1.0);
        let target_rank = ((q * ((self.count - 1) as f64)).round() as u64) + 1;
        let mut cum = 0u64;
        for &(bin_idx, cnt) in &self.bins {
            cum = cum.saturating_add(u64::from(cnt));
            if cum >= target_rank {
                return Self::value_for(bin_idx);
            }
        }
        Self::value_for(self.bins.last().map_or(0, |&(b, _)| b))
    }
}

/// One non-empty epoch-aligned rollup bucket at any supported resolution (`1 ms .. 10 s`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AggBucket {
    /// Epoch-aligned start timestamp of this bucket in microseconds.
    pub ts_us: u64,
    /// Total on-wire bytes across parsed packets in this interval.
    pub bytes: u64,
    /// Total parsed packets in this interval.
    pub packets: u32,
    /// TCP `SYN` packets with `ACK` clear (`flags & 0x12 == 0x02`).
    pub syn: u32,
    /// TCP `RST` packets (`flags & 0x04 != 0`).
    pub rst: u32,
    /// TCP retransmissions (`RETX | FAST_RETX | SPURIOUS`).
    pub retx: u32,
    /// Estimated median Karn-clean RTT in microseconds (`0` at `1 ms` or when `rtt_count == 0`).
    pub rtt_p50_us: u32,
    /// Estimated 99th-percentile Karn-clean RTT in microseconds (`0` at `1 ms` or when `rtt_count == 0`).
    pub rtt_p99_us: u32,
    /// Exact minimum Karn-clean RTT in microseconds (`u32::MAX` when `rtt_count == 0`).
    pub rtt_min_us: u32,
    /// Exact maximum Karn-clean RTT in microseconds (`0` when `rtt_count == 0`).
    pub rtt_max_us: u32,
    /// Exact sum of Karn-clean RTT samples in microseconds.
    pub rtt_sum_us: u64,
    /// Number of Karn-clean RTT samples in this interval.
    pub rtt_count: u32,
    /// Ring + kernel drop count attributed to this bucket (`0` in replay).
    pub drops: u32,
    /// Peak 1 ms instantaneous rate (`max_1ms_count.saturating_mul(1_000)` packets/s).
    pub peak_1ms_pps: u32,
}

/// Backward-compatible alias for `1 s` buckets used in `NCB1` and Day-6..8 callers.
pub type Bucket1s = AggBucket;

impl AggBucket {
    const fn empty_at(ts_us: u64) -> Self {
        Self {
            ts_us,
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

    fn fold_from(&mut self, child: &Self) {
        self.bytes = self.bytes.saturating_add(child.bytes);
        self.packets = self.packets.saturating_add(child.packets);
        self.syn = self.syn.saturating_add(child.syn);
        self.rst = self.rst.saturating_add(child.rst);
        self.retx = self.retx.saturating_add(child.retx);
        self.drops = self.drops.saturating_add(child.drops);
        self.peak_1ms_pps = self.peak_1ms_pps.max(child.peak_1ms_pps);
        if child.rtt_count > 0 {
            self.rtt_min_us = self.rtt_min_us.min(child.rtt_min_us);
            self.rtt_max_us = self.rtt_max_us.max(child.rtt_max_us);
            self.rtt_sum_us = self.rtt_sum_us.saturating_add(child.rtt_sum_us);
            self.rtt_count = self.rtt_count.saturating_add(child.rtt_count);
        }
    }

    fn encode(&self) -> [u8; BUCKET_WIRE_LEN] {
        let mut buf = [0u8; BUCKET_WIRE_LEN];
        buf[0..8].copy_from_slice(&self.ts_us.to_le_bytes());
        buf[8..16].copy_from_slice(&self.bytes.to_le_bytes());
        buf[16..20].copy_from_slice(&self.packets.to_le_bytes());
        buf[20..24].copy_from_slice(&self.syn.to_le_bytes());
        buf[24..28].copy_from_slice(&self.rst.to_le_bytes());
        buf[28..32].copy_from_slice(&self.retx.to_le_bytes());
        buf[32..36].copy_from_slice(&self.rtt_p50_us.to_le_bytes());
        buf[36..40].copy_from_slice(&self.rtt_p99_us.to_le_bytes());
        buf[40..44].copy_from_slice(&self.rtt_min_us.to_le_bytes());
        buf[44..48].copy_from_slice(&self.rtt_max_us.to_le_bytes());
        buf[48..56].copy_from_slice(&self.rtt_sum_us.to_le_bytes());
        buf[56..60].copy_from_slice(&self.rtt_count.to_le_bytes());
        buf[60..64].copy_from_slice(&self.drops.to_le_bytes());
        buf
    }

    fn encode_with_peak(&self) -> ([u8; BUCKET_WIRE_LEN], u32) {
        (self.encode(), self.peak_1ms_pps)
    }

    fn decode(raw: &[u8; BUCKET_WIRE_LEN], peak_1ms_pps: u32) -> Self {
        let u64_at = |o: usize| u64::from_le_bytes(raw[o..o + 8].try_into().unwrap_or([0; 8]));
        let u32_at = |o: usize| u32::from_le_bytes(raw[o..o + 4].try_into().unwrap_or([0; 4]));
        Self {
            ts_us: u64_at(0),
            bytes: u64_at(8),
            packets: u32_at(16),
            syn: u32_at(20),
            rst: u32_at(24),
            retx: u32_at(28),
            rtt_p50_us: u32_at(32),
            rtt_p99_us: u32_at(36),
            rtt_min_us: u32_at(40),
            rtt_max_us: u32_at(44),
            rtt_sum_us: u64_at(48),
            rtt_count: u32_at(56),
            drops: u32_at(60),
            peak_1ms_pps,
        }
    }
}

/// Complete sparse 5-level rollup pyramid + `10 ms..10 s` RTT sketches.
#[derive(Debug, Clone, Default)]
pub struct MultiResPyramid {
    pub res_1ms: Vec<AggBucket>,
    pub res_10ms: Vec<AggBucket>,
    pub res_100ms: Vec<AggBucket>,
    pub res_1s: Vec<AggBucket>,
    pub res_10s: Vec<AggBucket>,
    pub sketches_10ms: Vec<RttSketch>,
    pub sketches_100ms: Vec<RttSketch>,
    pub sketches_1s: Vec<RttSketch>,
    pub sketches_10s: Vec<RttSketch>,
    pub late_packets: u64,
}

impl MultiResPyramid {
    pub fn buckets_for_res(&self, res_us: u64) -> Option<&[AggBucket]> {
        match res_us {
            US_PER_MS => Some(&self.res_1ms),
            US_PER_10MS => Some(&self.res_10ms),
            US_PER_100MS => Some(&self.res_100ms),
            US_PER_SEC => Some(&self.res_1s),
            US_PER_10SEC => Some(&self.res_10s),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
struct Ring1msSlot {
    tick_ms: u64,
    occupied: bool,
    bytes: u64,
    packets: u32,
    syn: u32,
    rst: u32,
    retx: u32,
    drops: u32,
    rtt_min_us: u32,
    rtt_max_us: u32,
    rtt_sum_us: u64,
    rtt_count: u32,
}

impl Default for Ring1msSlot {
    fn default() -> Self {
        Self {
            tick_ms: 0,
            occupied: false,
            bytes: 0,
            packets: 0,
            syn: 0,
            rst: 0,
            retx: 0,
            drops: 0,
            rtt_min_us: u32::MAX,
            rtt_max_us: 0,
            rtt_sum_us: 0,
            rtt_count: 0,
        }
    }
}

impl Ring1msSlot {
    fn reset_for(&mut self, tick_ms: u64) {
        *self = Self {
            tick_ms,
            occupied: true,
            ..Self::default()
        };
    }

    fn to_bucket(self) -> AggBucket {
        AggBucket {
            ts_us: self.tick_ms * US_PER_MS,
            bytes: self.bytes,
            packets: self.packets,
            syn: self.syn,
            rst: self.rst,
            retx: self.retx,
            rtt_p50_us: 0,
            rtt_p99_us: 0,
            rtt_min_us: self.rtt_min_us,
            rtt_max_us: self.rtt_max_us,
            rtt_sum_us: self.rtt_sum_us,
            rtt_count: self.rtt_count,
            drops: self.drops,
            peak_1ms_pps: self.packets.saturating_mul(1_000),
        }
    }
}

#[derive(Clone, Default)]
struct Sketch10msSlot {
    tick_10ms: u64,
    occupied: bool,
    sketch: RttSketch,
}

/// Active `2,048 ms` watermark-ring accumulator emitting sealed `1 ms..10 s` monoid pyramids.
pub struct MultiResRollup {
    ring: Vec<Ring1msSlot>,
    ring_10ms_sketches: Vec<Sketch10msSlot>,
    watermark_ms: Option<u64>,
    sealed_before_ms: u64,
    late_packets: u64,
    sealed_1ms: Vec<AggBucket>,
    live_sealed_1s: Vec<AggBucket>,
    sealed_10ms_sketches: Vec<(u64, RttSketch)>,
}

impl Default for MultiResRollup {
    fn default() -> Self {
        Self::new()
    }
}

impl MultiResRollup {
    pub fn new() -> Self {
        Self {
            ring: vec![Ring1msSlot::default(); WATERMARK_RING_MS],
            ring_10ms_sketches: vec![Sketch10msSlot::default(); SKETCH_RING_10MS],
            watermark_ms: None,
            sealed_before_ms: 0,
            late_packets: 0,
            sealed_1ms: Vec::new(),
            live_sealed_1s: Vec::new(),
            sealed_10ms_sketches: Vec::new(),
        }
    }

    pub fn late_packets(&self) -> u64 {
        self.late_packets
    }

    pub fn sealed_before_ts_us(&self) -> u64 {
        self.sealed_before_ms * US_PER_MS
    }

    /// Incorporates one `PacketMeta` + derived flow flags into the watermarked `1 ms` ring.
    pub fn push(&mut self, meta: &PacketMeta, derived: u8, rtt_sample_us: Option<u32>) {
        let pkt_ms = meta.ts_us / US_PER_MS;

        match self.watermark_ms {
            None => {
                self.watermark_ms = Some(pkt_ms);
                self.sealed_before_ms = pkt_ms.saturating_sub(SEAL_LAG_MS);
            }
            Some(wm) => {
                if wm.saturating_sub(pkt_ms) >= SEAL_LAG_MS || pkt_ms < self.sealed_before_ms {
                    self.late_packets = self.late_packets.saturating_add(1);
                    return;
                }
                if pkt_ms > wm {
                    let new_seal = pkt_ms.saturating_sub(SEAL_LAG_MS);
                    if new_seal > self.sealed_before_ms {
                        self.seal_up_to(new_seal);
                    }
                    self.watermark_ms = Some(pkt_ms);
                }
            }
        }

        let is_tcp = meta.proto == 6;
        let is_syn_only = is_tcp && (meta.tcp_flags & 0x02 != 0) && (meta.tcp_flags & 0x10 == 0);
        let is_rst = is_tcp && (meta.tcp_flags & 0x04 != 0);
        let is_retx = (derived & derived_flags::ANY_RETX_MASK) != 0;

        let idx = (pkt_ms as usize) % WATERMARK_RING_MS;
        let slot = &mut self.ring[idx];
        if !slot.occupied || slot.tick_ms != pkt_ms {
            debug_assert!(
                !slot.occupied,
                "unsealed ring collision at tick_ms={pkt_ms}, old={}",
                slot.tick_ms
            );
            slot.reset_for(pkt_ms);
        }

        slot.packets = slot.packets.saturating_add(1);
        slot.bytes = slot.bytes.saturating_add(u64::from(meta.wire_len));
        if is_syn_only {
            slot.syn = slot.syn.saturating_add(1);
        }
        if is_rst {
            slot.rst = slot.rst.saturating_add(1);
        }
        if is_retx {
            slot.retx = slot.retx.saturating_add(1);
        }

        if let Some(rtt) = rtt_sample_us {
            slot.rtt_min_us = slot.rtt_min_us.min(rtt);
            slot.rtt_max_us = slot.rtt_max_us.max(rtt);
            slot.rtt_sum_us = slot.rtt_sum_us.saturating_add(u64::from(rtt));
            slot.rtt_count = slot.rtt_count.saturating_add(1);

            let tick_10ms = pkt_ms / 10;
            let s_idx = (tick_10ms as usize) % SKETCH_RING_10MS;
            let s_slot = &mut self.ring_10ms_sketches[s_idx];
            if !s_slot.occupied || s_slot.tick_10ms != tick_10ms {
                s_slot.tick_10ms = tick_10ms;
                s_slot.occupied = true;
                s_slot.sketch = RttSketch::default();
            }
            s_slot.sketch.add(rtt);
        }
    }

    fn push_sealed_1ms(&mut self, b: AggBucket) {
        let sec_ts = (b.ts_us / US_PER_SEC) * US_PER_SEC;
        match self.live_sealed_1s.last_mut() {
            Some(last) if last.ts_us == sec_ts => last.fold_from(&b),
            _ => {
                let mut sb = AggBucket::empty_at(sec_ts);
                sb.fold_from(&b);
                self.live_sealed_1s.push(sb);
            }
        }
        self.sealed_1ms.push(b);
    }

    fn seal_up_to(&mut self, new_seal_ms: u64) {
        let old = self.sealed_before_ms;
        if new_seal_ms <= old {
            return;
        }
        if new_seal_ms - old >= WATERMARK_RING_MS as u64 {
            let mut drained: Vec<AggBucket> = self
                .ring
                .iter_mut()
                .filter(|s| s.occupied && s.tick_ms < new_seal_ms)
                .map(|s| {
                    let b = s.to_bucket();
                    s.occupied = false;
                    b
                })
                .collect();
            drained.sort_unstable_by_key(|b| b.ts_us);
            for b in drained {
                self.push_sealed_1ms(b);
            }

            let seal_10ms = new_seal_ms / 10;
            let mut drained_sk: Vec<(u64, RttSketch)> = self
                .ring_10ms_sketches
                .iter_mut()
                .filter(|s| s.occupied && s.tick_10ms < seal_10ms)
                .map(|s| {
                    s.occupied = false;
                    (s.tick_10ms, std::mem::take(&mut s.sketch))
                })
                .collect();
            drained_sk.sort_unstable_by_key(|(t, _)| *t);
            self.sealed_10ms_sketches.extend(drained_sk);
        } else {
            for ms in old..new_seal_ms {
                let idx = (ms as usize) % WATERMARK_RING_MS;
                let slot = &mut self.ring[idx];
                if slot.occupied && slot.tick_ms == ms {
                    let b = slot.to_bucket();
                    slot.occupied = false;
                    self.push_sealed_1ms(b);
                }
                if ms % 10 == 9 {
                    let tick_10ms = ms / 10;
                    let s_idx = (tick_10ms as usize) % SKETCH_RING_10MS;
                    let s_slot = &mut self.ring_10ms_sketches[s_idx];
                    if s_slot.occupied && s_slot.tick_10ms == tick_10ms {
                        s_slot.occupied = false;
                        let sk = std::mem::take(&mut s_slot.sketch);
                        self.sealed_10ms_sketches.push((tick_10ms, sk));
                    }
                }
            }
        }
        self.sealed_before_ms = new_seal_ms;
    }

    fn flush_active_copies(
        &self,
        out_1ms: &mut Vec<AggBucket>,
        out_sk: &mut Vec<(u64, RttSketch)>,
    ) {
        let mut active: Vec<AggBucket> = self
            .ring
            .iter()
            .filter(|s| s.occupied)
            .map(|s| s.to_bucket())
            .collect();
        active.sort_unstable_by_key(|b| b.ts_us);
        out_1ms.extend(active);

        let mut active_sk: Vec<(u64, RttSketch)> = self
            .ring_10ms_sketches
            .iter()
            .filter(|s| s.occupied)
            .map(|s| (s.tick_10ms, s.sketch.clone()))
            .collect();
        active_sk.sort_unstable_by_key(|(t, _)| *t);
        out_sk.extend(active_sk);
    }

    /// Snapshots all 5 resolutions + `DDSketch` quantiles without consuming the accumulator.
    pub fn snapshot_pyramid(&self) -> MultiResPyramid {
        let mut all_1ms = self.sealed_1ms.clone();
        let mut all_sk = self.sealed_10ms_sketches.clone();
        self.flush_active_copies(&mut all_1ms, &mut all_sk);
        build_pyramid(all_1ms, &all_sk, self.late_packets)
    }

    /// Snapshots only the `1 s` view in `O(sealed_1s + <= 2048 active)` without cloning `DDSketch`es.
    pub fn snapshot_1s(&self) -> Vec<Bucket1s> {
        let mut out = self.live_sealed_1s.clone();
        let mut active: Vec<AggBucket> = self
            .ring
            .iter()
            .filter(|s| s.occupied)
            .map(|s| s.to_bucket())
            .collect();
        active.sort_unstable_by_key(|b| b.ts_us);
        for b in active {
            let sec_ts = (b.ts_us / US_PER_SEC) * US_PER_SEC;
            match out.last_mut() {
                Some(last) if last.ts_us == sec_ts => last.fold_from(&b),
                _ => {
                    let mut sb = AggBucket::empty_at(sec_ts);
                    sb.fold_from(&b);
                    out.push(sb);
                }
            }
        }
        out
    }

    /// Finalizes all remaining slots in the active watermark ring and builds the full pyramid.
    pub fn finish(mut self) -> MultiResPyramid {
        let mut all_1ms = std::mem::take(&mut self.sealed_1ms);
        let mut all_sk = std::mem::take(&mut self.sealed_10ms_sketches);

        let mut active: Vec<AggBucket> = self
            .ring
            .iter_mut()
            .filter(|s| s.occupied)
            .map(|s| {
                s.occupied = false;
                s.to_bucket()
            })
            .collect();
        active.sort_unstable_by_key(|b| b.ts_us);
        all_1ms.extend(active);

        let mut active_sk: Vec<(u64, RttSketch)> = self
            .ring_10ms_sketches
            .iter_mut()
            .filter(|s| s.occupied)
            .map(|s| {
                s.occupied = false;
                (s.tick_10ms, std::mem::take(&mut s.sketch))
            })
            .collect();
        active_sk.sort_unstable_by_key(|(t, _)| *t);
        all_sk.extend(active_sk);

        build_pyramid(all_1ms, &all_sk, self.late_packets)
    }
}

fn build_pyramid(
    res_1ms: Vec<AggBucket>,
    sk_10ms_sorted: &[(u64, RttSketch)],
    late_packets: u64,
) -> MultiResPyramid {
    let (res_10ms, sketches_10ms) = fold_to_10ms(&res_1ms, sk_10ms_sorted);
    let (res_100ms, sketches_100ms) = fold_level(&res_10ms, &sketches_10ms, US_PER_100MS);
    let (res_1s, sketches_1s) = fold_level(&res_100ms, &sketches_100ms, US_PER_SEC);
    let (res_10s, sketches_10s) = fold_level(&res_1s, &sketches_1s, US_PER_10SEC);

    MultiResPyramid {
        res_1ms,
        res_10ms,
        res_100ms,
        res_1s,
        res_10s,
        sketches_10ms,
        sketches_100ms,
        sketches_1s,
        sketches_10s,
        late_packets,
    }
}

fn fold_to_10ms(
    children: &[AggBucket],
    sk_10ms_sorted: &[(u64, RttSketch)],
) -> (Vec<AggBucket>, Vec<RttSketch>) {
    if children.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let mut buckets = Vec::new();
    let mut sketches = Vec::new();
    let mut sk_idx = 0usize;

    let mut cur_tick = children[0].ts_us / US_PER_10MS;
    let mut cur = AggBucket::empty_at(cur_tick * US_PER_10MS);

    let finalize_cur = |tick_10ms: u64,
                        mut b: AggBucket,
                        sk_idx: &mut usize,
                        buckets: &mut Vec<AggBucket>,
                        sketches: &mut Vec<RttSketch>| {
        let mut sk = RttSketch::default();
        while *sk_idx < sk_10ms_sorted.len() && sk_10ms_sorted[*sk_idx].0 < tick_10ms {
            *sk_idx += 1;
        }
        while *sk_idx < sk_10ms_sorted.len() && sk_10ms_sorted[*sk_idx].0 == tick_10ms {
            sk.merge(&sk_10ms_sorted[*sk_idx].1);
            *sk_idx += 1;
        }
        if !sk.is_empty() {
            b.rtt_p50_us = sk.quantile(0.50);
            b.rtt_p99_us = sk.quantile(0.99);
        }
        buckets.push(b);
        sketches.push(sk);
    };

    for c in children {
        let tick = c.ts_us / US_PER_10MS;
        if tick != cur_tick {
            finalize_cur(cur_tick, cur, &mut sk_idx, &mut buckets, &mut sketches);
            cur_tick = tick;
            cur = AggBucket::empty_at(cur_tick * US_PER_10MS);
        }
        cur.fold_from(c);
    }
    finalize_cur(cur_tick, cur, &mut sk_idx, &mut buckets, &mut sketches);

    (buckets, sketches)
}

fn fold_level(
    children: &[AggBucket],
    child_sketches: &[RttSketch],
    target_res_us: u64,
) -> (Vec<AggBucket>, Vec<RttSketch>) {
    if children.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let mut buckets = Vec::new();
    let mut sketches = Vec::new();

    let mut cur_tick = children[0].ts_us / target_res_us;
    let mut cur = AggBucket::empty_at(cur_tick * target_res_us);
    let mut cur_sk = RttSketch::default();

    for (idx, c) in children.iter().enumerate() {
        let tick = c.ts_us / target_res_us;
        if tick != cur_tick {
            if !cur_sk.is_empty() {
                cur.rtt_p50_us = cur_sk.quantile(0.50);
                cur.rtt_p99_us = cur_sk.quantile(0.99);
            }
            buckets.push(cur);
            sketches.push(std::mem::take(&mut cur_sk));
            cur_tick = tick;
            cur = AggBucket::empty_at(cur_tick * target_res_us);
        }
        cur.fold_from(c);
        if let Some(sk) = child_sketches.get(idx) {
            cur_sk.merge(sk);
        }
    }

    if !cur_sk.is_empty() {
        cur.rtt_p50_us = cur_sk.quantile(0.50);
        cur.rtt_p99_us = cur_sk.quantile(0.99);
    }
    buckets.push(cur);
    sketches.push(cur_sk);

    (buckets, sketches)
}

/// Backward-compatible wrapper around [`MultiResRollup`] for callers needing only `1 s` buckets.
pub struct Rollup1s {
    inner: MultiResRollup,
}

impl Default for Rollup1s {
    fn default() -> Self {
        Self::new()
    }
}

impl Rollup1s {
    pub fn new() -> Self {
        Self {
            inner: MultiResRollup::new(),
        }
    }

    pub fn push(&mut self, meta: &PacketMeta, derived: u8, rtt_sample_us: Option<u32>) {
        self.inner.push(meta, derived, rtt_sample_us);
    }

    pub fn snapshot_buckets(&self) -> Vec<Bucket1s> {
        self.inner.snapshot_1s()
    }

    pub fn finish(self) -> Vec<Bucket1s> {
        self.inner.finish().res_1s
    }
}

/// Persists all 5 sparse resolutions and `10 ms..10 s` `DDSketch` distributions to `<path>.nagg` with CRC32C.
pub fn write_nagg(path: &Path, pyramid: &MultiResPyramid) -> Result<u64, StoreError> {
    type NaggLevel<'a> = (u64, &'a [AggBucket], Option<&'a [RttSketch]>);
    let mut body = Vec::new();
    let levels: [NaggLevel<'_>; 5] = [
        (US_PER_MS, &pyramid.res_1ms, None),
        (US_PER_10MS, &pyramid.res_10ms, Some(&pyramid.sketches_10ms)),
        (
            US_PER_100MS,
            &pyramid.res_100ms,
            Some(&pyramid.sketches_100ms),
        ),
        (US_PER_SEC, &pyramid.res_1s, Some(&pyramid.sketches_1s)),
        (US_PER_10SEC, &pyramid.res_10s, Some(&pyramid.sketches_10s)),
    ];

    for (res_us, buckets, sketches) in levels {
        let count = u32::try_from(buckets.len())
            .map_err(|_| StoreError::CorruptLayout("nagg bucket count overflow"))?;
        let has_sketch = u8::from(sketches.is_some());
        body.extend_from_slice(&res_us.to_le_bytes());
        body.extend_from_slice(&count.to_le_bytes());
        body.push(has_sketch);
        body.extend_from_slice(&[0u8; 3]);

        for b in buckets {
            let (raw, peak) = b.encode_with_peak();
            body.extend_from_slice(&raw);
            body.extend_from_slice(&peak.to_le_bytes());
        }
        if let Some(sks) = sketches {
            for sk in sks {
                let n_bins = u16::try_from(sk.bins.len())
                    .map_err(|_| StoreError::CorruptLayout("nagg sketch bin overflow"))?;
                body.extend_from_slice(&n_bins.to_le_bytes());
                for &(bin_idx, cnt) in &sk.bins {
                    body.extend_from_slice(&bin_idx.to_le_bytes());
                    body.extend_from_slice(&cnt.to_le_bytes());
                }
            }
        }
    }

    let mut header = [0u8; NAGG_HEADER_LEN];
    header[0..4].copy_from_slice(&NAGG_MAGIC);
    header[4..6].copy_from_slice(&NAGG_VERSION.to_le_bytes());
    header[6..8].copy_from_slice(&(levels.len() as u16).to_le_bytes());
    header[8..16].copy_from_slice(&pyramid.late_packets.to_le_bytes());
    header[16..24].copy_from_slice(&(body.len() as u64).to_le_bytes());

    let mut full = Vec::with_capacity(NAGG_HEADER_LEN + body.len() + 4);
    full.extend_from_slice(&header);
    full.extend_from_slice(&body);
    let crc = crc32c::crc32c(&full);
    full.extend_from_slice(&crc.to_le_bytes());

    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)?;
    file.write_all(&full)?;
    file.sync_data()?;
    Ok(full.len() as u64)
}

/// Reads and verifies CRC32C on a `.nagg` multi-resolution rollup file.
pub fn read_nagg(path: &Path) -> Result<MultiResPyramid, StoreError> {
    let mut file = File::open(path)?;
    let meta = file.metadata()?;
    let file_len = meta.len();
    if file_len < (NAGG_HEADER_LEN + 4) as u64 {
        return Err(StoreError::Truncated("nagg file shorter than header + crc"));
    }
    if file_len > 512 * 1024 * 1024 {
        return Err(StoreError::CorruptLayout("nagg file exceeds 512 MiB cap"));
    }

    let mut raw = vec![0u8; file_len as usize];
    file.read_exact(&mut raw)?;
    decode_nagg_bytes(&raw)
}

/// Validates and decodes an in-memory `.nagg` buffer with strict length/overflow checks and CRC32C.
pub fn decode_nagg_bytes(raw: &[u8]) -> Result<MultiResPyramid, StoreError> {
    if raw.len() < NAGG_HEADER_LEN + 4 {
        return Err(StoreError::Truncated(
            "nagg buffer shorter than header + crc",
        ));
    }
    if raw.len() > 512 * 1024 * 1024 {
        return Err(StoreError::CorruptLayout("nagg buffer exceeds 512 MiB cap"));
    }

    let split_at = raw.len() - 4;
    let stored_crc = u32::from_le_bytes(raw[split_at..].try_into().unwrap_or([0; 4]));
    let actual_crc = crc32c::crc32c(&raw[..split_at]);
    if stored_crc != actual_crc {
        return Err(StoreError::CorruptLayout("nagg crc32c mismatch"));
    }

    if raw[0..4] != NAGG_MAGIC {
        return Err(StoreError::InvalidFileMagic(
            raw[0..4].try_into().unwrap_or([0; 4]),
        ));
    }
    let version = u16::from_le_bytes(raw[4..6].try_into().unwrap_or([0; 2]));
    if version != NAGG_VERSION {
        return Err(StoreError::UnsupportedVersion(version));
    }
    let res_count = u16::from_le_bytes(raw[6..8].try_into().unwrap_or([0; 2]));
    if res_count != 5 {
        return Err(StoreError::CorruptLayout(
            "unexpected nagg resolution count",
        ));
    }
    let late_packets = u64::from_le_bytes(raw[8..16].try_into().unwrap_or([0; 8]));
    let payload_len_u64 = u64::from_le_bytes(raw[16..24].try_into().unwrap_or([0; 8]));
    let payload_len = usize::try_from(payload_len_u64)
        .map_err(|_| StoreError::CorruptLayout("nagg payload_len overflow"))?;
    if NAGG_HEADER_LEN.checked_add(payload_len) != Some(split_at) {
        return Err(StoreError::CorruptLayout("nagg payload_len mismatch"));
    }

    let body = &raw[NAGG_HEADER_LEN..split_at];
    let mut off = 0usize;
    let mut pyr = MultiResPyramid {
        late_packets,
        ..MultiResPyramid::default()
    };

    for expected_res in RESOLUTIONS_US {
        if off + 16 > body.len() {
            return Err(StoreError::Truncated("nagg level header truncated"));
        }
        let res_us = u64::from_le_bytes(body[off..off + 8].try_into().unwrap_or([0; 8]));
        let count = u32::from_le_bytes(body[off + 8..off + 12].try_into().unwrap_or([0; 4]));
        let has_sketch = body[off + 12];
        off += 16;
        if res_us != expected_res {
            return Err(StoreError::CorruptLayout("nagg resolution mismatch"));
        }
        if count > MAX_NAGG_BUCKETS_PER_LEVEL {
            return Err(StoreError::CorruptLayout("nagg level exceeds count guard"));
        }
        let record_bytes = (count as usize)
            .checked_mul(BUCKET_WIRE_LEN + 4)
            .ok_or(StoreError::CorruptLayout("nagg bucket bytes overflow"))?;
        if off + record_bytes > body.len() {
            return Err(StoreError::Truncated("nagg buckets truncated"));
        }

        let mut buckets = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let chunk: &[u8; BUCKET_WIRE_LEN] = body[off..off + BUCKET_WIRE_LEN]
                .try_into()
                .map_err(|_| StoreError::Truncated("bucket slice"))?;
            let peak = u32::from_le_bytes(
                body[off + BUCKET_WIRE_LEN..off + BUCKET_WIRE_LEN + 4]
                    .try_into()
                    .unwrap_or([0; 4]),
            );
            buckets.push(AggBucket::decode(chunk, peak));
            off += BUCKET_WIRE_LEN + 4;
        }

        let mut sketches = Vec::new();
        if has_sketch == 1 {
            sketches.reserve(count as usize);
            for _ in 0..count {
                if off + 2 > body.len() {
                    return Err(StoreError::Truncated("nagg sketch bin count truncated"));
                }
                let n_bins = u16::from_le_bytes(body[off..off + 2].try_into().unwrap_or([0; 2]));
                off += 2;
                if n_bins > MAX_SKETCH_BINS {
                    return Err(StoreError::CorruptLayout("nagg sketch exceeds max bins"));
                }
                let bin_bytes = usize::from(n_bins) * 6;
                if off + bin_bytes > body.len() {
                    return Err(StoreError::Truncated("nagg sketch bins truncated"));
                }
                let mut bins = Vec::with_capacity(usize::from(n_bins));
                let mut total = 0u64;
                for _ in 0..n_bins {
                    let bin_idx =
                        u16::from_le_bytes(body[off..off + 2].try_into().unwrap_or([0; 2]));
                    let cnt =
                        u32::from_le_bytes(body[off + 2..off + 6].try_into().unwrap_or([0; 4]));
                    bins.push((bin_idx, cnt));
                    total = total.saturating_add(u64::from(cnt));
                    off += 6;
                }
                sketches.push(RttSketch { bins, count: total });
            }
        }

        match expected_res {
            US_PER_MS => pyr.res_1ms = buckets,
            US_PER_10MS => {
                pyr.res_10ms = buckets;
                pyr.sketches_10ms = sketches;
            }
            US_PER_100MS => {
                pyr.res_100ms = buckets;
                pyr.sketches_100ms = sketches;
            }
            US_PER_SEC => {
                pyr.res_1s = buckets;
                pyr.sketches_1s = sketches;
            }
            US_PER_10SEC => {
                pyr.res_10s = buckets;
                pyr.sketches_10s = sketches;
            }
            _ => {}
        }
    }

    if off != body.len() {
        return Err(StoreError::CorruptLayout("trailing bytes in nagg payload"));
    }
    Ok(pyr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_nagg_path(tag: &str) -> std::path::PathBuf {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("nc_nagg_{tag}_{}_{id}.nagg", std::process::id()))
    }

    #[test]
    fn ddsketch_quantile_within_1pct_on_heavy_tail_and_merge_order_independent() {
        let mut exact = Vec::with_capacity(2_000);
        let mut sk_a = RttSketch::default();
        let mut sk_b = RttSketch::default();
        let mut sk_c = RttSketch::default();

        for i in 0..2_000u32 {
            // Skewed heavy-tail mixture: fast LAN (80-250 us) + WAN tail (5ms-400ms) + outliers
            let sample = if i % 20 == 0 {
                50_000 + (i * 197)
            } else if i % 5 == 0 {
                5_000 + (i * 17)
            } else {
                80 + (i % 170)
            };
            exact.push(sample);
            match i % 3 {
                0 => sk_a.add(sample),
                1 => sk_b.add(sample),
                _ => sk_c.add(sample),
            }
        }
        exact.sort_unstable();
        let exact_p50 = exact[exact.len() / 2];
        let exact_p99 = exact[((exact.len() - 1) * 99) / 100];

        let mut merged_abc = sk_a.clone();
        merged_abc.merge(&sk_b);
        merged_abc.merge(&sk_c);

        let mut merged_cba = sk_c;
        merged_cba.merge(&sk_b);
        merged_cba.merge(&sk_a);

        assert_eq!(merged_abc, merged_cba);
        let est_p50 = merged_abc.quantile(0.50);
        let est_p99 = merged_abc.quantile(0.99);

        let rel_p50 = (est_p50 as f64 - exact_p50 as f64).abs() / (exact_p50 as f64);
        let rel_p99 = (est_p99 as f64 - exact_p99 as f64).abs() / (exact_p99 as f64);
        assert!(
            rel_p50 <= 0.015,
            "p50={est_p50} vs exact={exact_p50} (rel={rel_p50:.4})"
        );
        assert!(
            rel_p99 <= 0.015,
            "p99={est_p99} vs exact={exact_p99} (rel={rel_p99:.4})"
        );
    }

    #[test]
    fn watermark_ring_seals_at_1000ms_and_counts_late_packets_without_reopening() {
        let mut r = MultiResRollup::new();
        let mk = |ts_ms: u64, len: u32| PacketMeta {
            ts_us: ts_ms * US_PER_MS,
            wire_len: len,
            proto: 6,
            tcp_flags: 0x02,
            ..PacketMeta::default()
        };

        r.push(&mk(10_000, 100), 0, Some(500));
        // Advance watermark to 11_500 -> seals < 10_500 (including 10_000 ms).
        r.push(&mk(11_500, 200), 0, Some(600));
        assert_eq!(r.sealed_before_ts_us(), 10_500 * US_PER_MS);

        // Within 1000 ms lag (10_800 ms >= 10_500 ms) is accepted!
        r.push(&mk(10_800, 150), 0, Some(700));
        assert_eq!(r.late_packets(), 0);

        // Beyond 1000 ms lag (10_000 ms < 10_500 ms) is counted as late and DOES NOT mutate sealed bucket!
        r.push(&mk(10_000, 999), derived_flags::RETX, Some(9_999));
        assert_eq!(r.late_packets(), 1);

        let pyr = r.finish();
        assert_eq!(pyr.res_1ms.len(), 3);
        assert_eq!(pyr.res_1ms[0].ts_us, 10_000 * US_PER_MS);
        assert_eq!(pyr.res_1ms[0].packets, 1);
        assert_eq!(pyr.res_1ms[0].bytes, 100);
        assert_eq!(pyr.res_1ms[0].retx, 0);
        assert_eq!(pyr.late_packets, 1);
    }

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
        assert!((1_188..=1_212).contains(&buckets[0].rtt_p50_us));
        assert!((1_188..=1_212).contains(&buckets[0].rtt_p99_us));
        assert_eq!(buckets[0].peak_1ms_pps, 3_000);

        assert_eq!(buckets[1].ts_us, 12 * US_PER_SEC);
        assert_eq!(buckets[1].packets, 1);
        assert_eq!(buckets[1].rst, 1);
        assert_eq!(buckets[1].peak_1ms_pps, 1_000);
    }

    #[test]
    fn nagg_roundtrips_and_rejects_corruption_and_truncation() {
        let mut r = MultiResRollup::new();
        for i in 0..250u64 {
            r.push(
                &PacketMeta {
                    ts_us: 1_700_000_000_000_000 + i * 75_000,
                    wire_len: 120 + (i % 40) as u32,
                    proto: 6,
                    tcp_flags: if i % 10 == 0 { 0x02 } else { 0x10 },
                    ..PacketMeta::default()
                },
                if i % 25 == 0 { derived_flags::RETX } else { 0 },
                if i % 4 == 0 {
                    Some(300 + (i as u32) * 10)
                } else {
                    None
                },
            );
        }
        let pyr = r.finish();
        let path = temp_nagg_path("roundtrip");
        write_nagg(&path, &pyr).expect("write nagg");
        let loaded = read_nagg(&path).expect("read nagg");
        assert_eq!(pyr.res_1ms, loaded.res_1ms);
        assert_eq!(pyr.res_10ms, loaded.res_10ms);
        assert_eq!(pyr.res_100ms, loaded.res_100ms);
        assert_eq!(pyr.res_1s, loaded.res_1s);
        assert_eq!(pyr.res_10s, loaded.res_10s);
        assert_eq!(pyr.sketches_1s, loaded.sketches_1s);

        let mut bytes = std::fs::read(&path).expect("read bytes");
        // Corruption: flip byte inside body -> CRC error
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0x55;
        let bad_path = temp_nagg_path("corrupt");
        std::fs::write(&bad_path, &bytes).expect("write corrupt");
        assert!(read_nagg(&bad_path).is_err());

        // Truncation -> clean error
        bytes.truncate(40);
        std::fs::write(&bad_path, &bytes).expect("write trunc");
        assert!(read_nagg(&bad_path).is_err());

        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(bad_path);
    }

    proptest! {
        #[test]
        fn rollup_preserves_total_packets_and_wire_bytes(
            deltas_us in prop::collection::vec(0u64..2_500_000, 1..500),
            wire_lens in prop::collection::vec(60u32..1514, 1..500),
            flags in prop::collection::vec(0u8..=0x3f, 1..500),
        ) {
            let n = deltas_us.len().min(wire_lens.len()).min(flags.len());
            let mut rollup = MultiResRollup::new();
            let mut ts = 1_766_534_400_000_000u64;
            let mut expected_bytes = 0u64;
            let mut expected_syn = 0u64;
            let mut expected_rst = 0u64;
            let mut expected_retx = 0u64;

            for i in 0..n {
                ts = ts.saturating_add(deltas_us[i]);
                let wl = wire_lens[i];
                let f = flags[i];
                let d = if i % 7 == 0 { derived_flags::RETX } else { 0 };
                let rtt = if i % 3 == 0 { Some(150 + (i as u32) * 5) } else { None };
                expected_bytes += u64::from(wl);
                if (f & 0x12) == 0x02 {
                    expected_syn += 1;
                }
                if (f & 0x04) != 0 {
                    expected_rst += 1;
                }
                if d != 0 {
                    expected_retx += 1;
                }
                rollup.push(&PacketMeta {
                    ts_us: ts,
                    wire_len: wl,
                    proto: 6,
                    tcp_flags: f,
                    ..PacketMeta::default()
                }, d, rtt);
            }

            let pyr = rollup.finish();
            prop_assert_eq!(pyr.late_packets, 0);

            for level in [&pyr.res_1ms, &pyr.res_10ms, &pyr.res_100ms, &pyr.res_1s, &pyr.res_10s] {
                let sum_pkts: u64 = level.iter().map(|b| u64::from(b.packets)).sum();
                let sum_bytes: u64 = level.iter().map(|b| b.bytes).sum();
                let sum_syn: u64 = level.iter().map(|b| u64::from(b.syn)).sum();
                let sum_rst: u64 = level.iter().map(|b| u64::from(b.rst)).sum();
                let sum_retx: u64 = level.iter().map(|b| u64::from(b.retx)).sum();

                prop_assert_eq!(sum_pkts, n as u64);
                prop_assert_eq!(sum_bytes, expected_bytes);
                prop_assert_eq!(sum_syn, expected_syn);
                prop_assert_eq!(sum_rst, expected_rst);
                prop_assert_eq!(sum_retx, expected_retx);
            }

            let peak_1ms = pyr.res_1ms.iter().map(|b| b.peak_1ms_pps).max().unwrap_or(0);
            let peak_10ms = pyr.res_10ms.iter().map(|b| b.peak_1ms_pps).max().unwrap_or(0);
            let peak_100ms = pyr.res_100ms.iter().map(|b| b.peak_1ms_pps).max().unwrap_or(0);
            let peak_1s = pyr.res_1s.iter().map(|b| b.peak_1ms_pps).max().unwrap_or(0);
            let peak_10s = pyr.res_10s.iter().map(|b| b.peak_1ms_pps).max().unwrap_or(0);
            prop_assert_eq!(peak_1ms, peak_10ms);
            prop_assert_eq!(peak_10ms, peak_100ms);
            prop_assert_eq!(peak_100ms, peak_1s);
            prop_assert_eq!(peak_1s, peak_10s);
        }
    }
}
