//! Heuristic header-only incident markers (`D14` §D–H).
//!
//! Uses `RollingRobustStats` (60-second circular median + `1.4826 * MAD`), normalized non-parametric
//! CUSUM, 5-second warmup with emergency `WarmupFloor`, Schmitt-trigger hysteresis (`T_enter > T_exit`),
//! `4 s` cooldown merging, baseline freeze during anomalies, and bounded `SpaceSavingTopK (k=16)`.
//! All emitted records are honest statistical markers, never definitive attack attribution.

use crate::flow::{FlowOutcome, derived_flags};
use crate::store::StoreError;
use nc_parse::PacketMeta;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::path::Path;

const NINC_MAGIC: [u8; 4] = *b"NINC";
const NINC_VERSION: u16 = 1;
const ROLLING_WINDOW_SECS: usize = 60;
const SPACE_SAVING_K: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum IncidentKind {
    SynFlood = 0,
    RstStorm = 1,
    RetransmitSpike = 2,
    Microburst = 3,
    CaptureDrop = 4,
}

impl IncidentKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SynFlood => "syn_flood",
            Self::RstStorm => "rst_storm",
            Self::RetransmitSpike => "retransmit_spike",
            Self::Microburst => "microburst",
            Self::CaptureDrop => "capture_drop",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "syn_flood" => Some(Self::SynFlood),
            "rst_storm" => Some(Self::RstStorm),
            "retransmit_spike" => Some(Self::RetransmitSpike),
            "microburst" => Some(Self::Microburst),
            "capture_drop" => Some(Self::CaptureDrop),
            _ => None,
        }
    }

    fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::SynFlood),
            1 => Some(Self::RstStorm),
            2 => Some(Self::RetransmitSpike),
            3 => Some(Self::Microburst),
            4 => Some(Self::CaptureDrop),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Severity {
    Info = 0,
    Warn = 1,
    Crit = 2,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Crit => "crit",
        }
    }

    fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Info),
            1 => Some(Self::Warn),
            2 => Some(Self::Crit),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CaptureVisibility {
    Bidirectional = 0,
    UnidirectionalDegraded = 1,
    WarmupFloor = 2,
}

impl CaptureVisibility {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bidirectional => "bidirectional",
            Self::UnidirectionalDegraded => "unidirectional_degraded",
            Self::WarmupFloor => "warmup_floor",
        }
    }

    fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Bidirectional),
            1 => Some(Self::UnidirectionalDegraded),
            2 => Some(Self::WarmupFloor),
            _ => None,
        }
    }
}

/// Configurable v1 detector parameters (`D14` §H.2 starting defaults).
#[derive(Debug, Clone, PartialEq)]
pub struct DetectorConfig {
    pub warmup_secs: usize,
    pub m_enter_secs: u32,
    pub cooldown_secs: u64,
    pub microburst_cooldown_secs: u64,
    // SYN flood
    pub syn_uncompleted_floor: u32,
    pub syn_completion_max_ratio: f64,
    pub syn_exit_uncompleted: u32,
    pub syn_exit_completion: f64,
    pub syn_degraded_floor: u32,
    pub syn_warmup_floor: u32,
    pub syn_mad_k: f64,
    pub syn_sigma_floor: f64,
    pub cusum_alpha_bal: f64,
    pub cusum_kappa: f64,
    pub cusum_enter: f64,
    pub cusum_degraded_enter: f64,
    pub cusum_exit: f64,
    pub cusum_n_min: f64,
    // RST storm
    pub rst_floor: u32,
    pub rst_min_ratio: f64,
    pub rst_exit_floor: u32,
    pub rst_mad_enter_k: f64,
    pub rst_mad_exit_k: f64,
    pub rst_sigma_floor: f64,
    pub rst_warmup_floor: u32,
    // Retransmit spike (byte-weighted)
    pub retx_min_payload_bytes: u64,
    pub retx_min_data_pkts: u32,
    pub retx_enter_byte_ratio: f64,
    pub retx_enter_pkt_ratio: f64,
    pub retx_exit_byte_ratio: f64,
    pub retx_exit_pkt_ratio: f64,
    pub retx_mad_k: f64,
    pub retx_sigma_floor_bytes: f64,
    pub retx_warmup_byte_ratio: f64,
    pub retx_warmup_min_bytes: u64,
    // Microburst
    pub microburst_1ms_min_bytes: u64,
    pub microburst_1ms_ratio: f64,
    pub microburst_10ms_min_bytes: u64,
    pub microburst_10ms_ratio: f64,
    // Capture drop
    pub drops_floor: u32,
}

impl Default for DetectorConfig {
    fn default() -> Self {
        Self {
            warmup_secs: 5,
            m_enter_secs: 2,
            cooldown_secs: 4,
            microburst_cooldown_secs: 2,
            syn_uncompleted_floor: 100,
            syn_completion_max_ratio: 0.35,
            syn_exit_uncompleted: 40,
            syn_exit_completion: 0.60,
            syn_degraded_floor: 200,
            syn_warmup_floor: 400,
            syn_mad_k: 6.0,
            syn_sigma_floor: 15.0,
            cusum_alpha_bal: 1.0,
            cusum_kappa: 0.25,
            cusum_enter: 1.5,
            cusum_degraded_enter: 2.0,
            cusum_exit: 0.5,
            cusum_n_min: 30.0,
            rst_floor: 25,
            rst_min_ratio: 0.15,
            rst_exit_floor: 12,
            rst_mad_enter_k: 6.0,
            rst_mad_exit_k: 2.5,
            rst_sigma_floor: 5.0,
            rst_warmup_floor: 100,
            retx_min_payload_bytes: 32 * 1024,
            retx_min_data_pkts: 50,
            retx_enter_byte_ratio: 0.05,
            retx_enter_pkt_ratio: 0.08,
            retx_exit_byte_ratio: 0.025,
            retx_exit_pkt_ratio: 0.04,
            retx_mad_k: 5.0,
            retx_sigma_floor_bytes: 2_048.0,
            retx_warmup_byte_ratio: 0.25,
            retx_warmup_min_bytes: 64 * 1024,
            microburst_1ms_min_bytes: 64 * 1024,
            microburst_1ms_ratio: 12.0,
            microburst_10ms_min_bytes: 256 * 1024,
            microburst_10ms_ratio: 8.0,
            drops_floor: 1,
        }
    }
}

/// Fixed 60-second stack ring for robust baseline `(median, 1.4826 * MAD)` estimation.
#[derive(Debug, Clone)]
pub struct RollingRobustStats {
    ring: [f64; ROLLING_WINDOW_SECS],
    scratch: [f64; ROLLING_WINDOW_SECS],
    len: usize,
    head: usize,
}

impl Default for RollingRobustStats {
    fn default() -> Self {
        Self::new()
    }
}

impl RollingRobustStats {
    pub const fn new() -> Self {
        Self {
            ring: [0.0; ROLLING_WINDOW_SECS],
            scratch: [0.0; ROLLING_WINDOW_SECS],
            len: 0,
            head: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn push(&mut self, value: f64) {
        if !value.is_finite() {
            return;
        }
        self.ring[self.head] = value;
        self.head = (self.head + 1) % ROLLING_WINDOW_SECS;
        if self.len < ROLLING_WINDOW_SECS {
            self.len += 1;
        }
    }

    /// Computes `(median, 1.4826 * MAD)` once at least `min_samples` exist (`D14` §D.3).
    pub fn median_and_mad(&mut self, min_samples: usize) -> Option<(f64, f64)> {
        if self.len < min_samples || self.len == 0 {
            return None;
        }
        self.scratch[..self.len].copy_from_slice(&self.ring[..self.len]);
        let s = &mut self.scratch[..self.len];
        s.sort_unstable_by(f64::total_cmp);
        let med = if self.len % 2 == 1 {
            s[self.len / 2]
        } else {
            0.5 * (s[self.len / 2 - 1] + s[self.len / 2])
        };
        for x in s.iter_mut() {
            *x = (*x - med).abs();
        }
        s.sort_unstable_by(f64::total_cmp);
        let mad = if self.len % 2 == 1 {
            s[self.len / 2]
        } else {
            0.5 * (s[self.len / 2 - 1] + s[self.len / 2])
        };
        Some((med, 1.4826 * mad))
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct TopSlot {
    key: u32,
    ip_hint: u32,
    count: u64,
}

/// Stack-allocated bounded Space-Saving heavy-hitter table (`K = 16`, 384 B, 0 heap allocs).
#[derive(Debug, Clone)]
pub struct SpaceSavingTopK {
    slots: [TopSlot; SPACE_SAVING_K],
    len: usize,
}

impl Default for SpaceSavingTopK {
    fn default() -> Self {
        Self::new()
    }
}

impl SpaceSavingTopK {
    pub const fn new() -> Self {
        Self {
            slots: [TopSlot {
                key: 0,
                ip_hint: 0,
                count: 0,
            }; SPACE_SAVING_K],
            len: 0,
        }
    }

    pub fn clear(&mut self) {
        self.len = 0;
    }

    pub fn increment(&mut self, key: u32, ip_hint: u32, amount: u64) {
        if amount == 0 {
            return;
        }
        for i in 0..self.len {
            if self.slots[i].key == key {
                self.slots[i].count = self.slots[i].count.saturating_add(amount);
                return;
            }
        }
        if self.len < SPACE_SAVING_K {
            self.slots[self.len] = TopSlot {
                key,
                ip_hint,
                count: amount,
            };
            self.len += 1;
            return;
        }
        let mut min_idx = 0usize;
        for i in 1..self.len {
            if self.slots[i].count < self.slots[min_idx].count {
                min_idx = i;
            }
        }
        let replaced = self.slots[min_idx].count;
        self.slots[min_idx] = TopSlot {
            key,
            ip_hint,
            count: replaced.saturating_add(amount),
        };
    }

    /// Discounts `amount` if `key` currently sits in the active summary (used to clear NAT SYNs on completion).
    pub fn decrement_sat(&mut self, key: u32, amount: u64) {
        for i in 0..self.len {
            if self.slots[i].key == key {
                self.slots[i].count = self.slots[i].count.saturating_sub(amount);
                return;
            }
        }
    }

    pub fn merge(&mut self, other: &Self) {
        for i in 0..other.len {
            let s = other.slots[i];
            if s.count > 0 {
                self.increment(s.key, s.ip_hint, s.count);
            }
        }
    }

    pub fn top_entries(&self, max: usize, key_is_flow_id: bool) -> Vec<OffenderEntry> {
        let mut tmp: Vec<TopSlot> = self.slots[..self.len]
            .iter()
            .copied()
            .filter(|s| s.count > 0)
            .collect();
        tmp.sort_unstable_by(|a, b| b.count.cmp(&a.count).then_with(|| a.key.cmp(&b.key)));
        tmp.into_iter()
            .take(max)
            .map(|s| OffenderEntry {
                key: s.key,
                ip_u32: s.ip_hint,
                count: s.count,
                is_flow_id: key_is_flow_id,
            })
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OffenderEntry {
    pub key: u32,
    pub ip_u32: u32,
    pub count: u64,
    pub is_flow_id: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct IncidentRecord {
    pub id: u64,
    pub kind: IncidentKind,
    pub severity: Severity,
    pub start_ts_us: u64,
    pub end_ts_us: u64,
    pub peak_ts_us: u64,
    pub peak_value: f64,
    pub threshold_value: f64,
    pub baseline_median: f64,
    pub capture_mode: CaptureVisibility,
    pub offenders: Vec<OffenderEntry>,
    pub summary: String,
}

/// Summary of one 1-second detection window (feeds both production ingest and `S1..S9` / `proptest` tests).
#[derive(Debug, Clone)]
pub struct WindowTick {
    pub ts_us: u64,
    pub packets: u32,
    pub bytes: u64,
    pub tcp_pkts: u32,
    pub tcp_data_pkts: u32,
    pub tcp_payload_bytes: u64,
    pub syn: u32,
    pub syn_ack: u32,
    pub handshake_completed: u32,
    pub fin: u32,
    pub rst: u32,
    pub retx_pkts: u32,
    pub retx_bytes: u64,
    pub drops: u32,
    pub peak_1ms_bytes: u64,
    pub peak_10ms_bytes: u64,
    pub syn_offenders: SpaceSavingTopK,
    pub rst_offenders: SpaceSavingTopK,
    pub retx_offenders: SpaceSavingTopK,
    pub burst_offenders: SpaceSavingTopK,
}

impl WindowTick {
    pub fn empty_at(ts_us: u64) -> Self {
        Self {
            ts_us,
            packets: 0,
            bytes: 0,
            tcp_pkts: 0,
            tcp_data_pkts: 0,
            tcp_payload_bytes: 0,
            syn: 0,
            syn_ack: 0,
            handshake_completed: 0,
            fin: 0,
            rst: 0,
            retx_pkts: 0,
            retx_bytes: 0,
            drops: 0,
            peak_1ms_bytes: 0,
            peak_10ms_bytes: 0,
            syn_offenders: SpaceSavingTopK::new(),
            rst_offenders: SpaceSavingTopK::new(),
            retx_offenders: SpaceSavingTopK::new(),
            burst_offenders: SpaceSavingTopK::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachinePhase {
    Warmup,
    Normal,
    Pending,
    Active,
    Cooldown,
}

#[derive(Debug, Clone)]
struct ActiveIncidentState {
    id: u64,
    kind: IncidentKind,
    severity: Severity,
    start_ts_us: u64,
    end_ts_us: u64,
    peak_ts_us: u64,
    peak_value: f64,
    threshold_value: f64,
    baseline_median: f64,
    capture_mode: CaptureVisibility,
    offenders: SpaceSavingTopK,
    offenders_are_flow: bool,
    extra_note: String,
}

#[derive(Debug, Clone)]
struct DetectorSlot {
    kind: IncidentKind,
    phase: MachinePhase,
    stats: RollingRobustStats,
    pending_count: u32,
    pending_start_ts_us: u64,
    pending_peak_val: f64,
    pending_thresh: f64,
    pending_baseline: f64,
    pending_sev: Severity,
    pending_mode: CaptureVisibility,
    pending_offenders: SpaceSavingTopK,
    pending_note: String,
    active: Option<ActiveIncidentState>,
    cooldown_left: u64,
}

impl DetectorSlot {
    fn new(kind: IncidentKind) -> Self {
        Self {
            kind,
            phase: MachinePhase::Warmup,
            stats: RollingRobustStats::new(),
            pending_count: 0,
            pending_start_ts_us: 0,
            pending_peak_val: 0.0,
            pending_thresh: 0.0,
            pending_baseline: 0.0,
            pending_sev: Severity::Warn,
            pending_mode: CaptureVisibility::Bidirectional,
            pending_offenders: SpaceSavingTopK::new(),
            pending_note: String::new(),
            active: None,
            cooldown_left: 0,
        }
    }

    fn clear_pending(&mut self) {
        self.pending_count = 0;
        self.pending_offenders.clear();
        self.pending_note.clear();
    }
}

struct EvalSignal<'a> {
    metric_val: f64,
    baseline_sample: f64,
    baseline_median: f64,
    threshold_val: f64,
    enter: bool,
    exit_ready: bool,
    severity: Severity,
    mode: CaptureVisibility,
    offenders: &'a SpaceSavingTopK,
    offenders_are_flow: bool,
    note: String,
}

/// Complete stateful v1 incident detector running per `1 s` window cleanly without hot-path allocations.
pub struct DetectEngine {
    cfg: DetectorConfig,
    next_id: u64,
    warmed_up: bool,
    saw_any_synack: bool,
    capture_mode: CaptureVisibility,
    syn_cusum_s: f64,
    avg_tcp_rate: f64,
    syn_det: DetectorSlot,
    rst_det: DetectorSlot,
    retx_det: DetectorSlot,
    burst_det: DetectorSlot,
    drop_det: DetectorSlot,
    emitted: Vec<IncidentRecord>,
    // Active per-second packet accumulator
    active_sec_us: Option<u64>,
    cur_win: WindowTick,
    ms_bytes: [u64; 1_000],
    ten_ms_bytes: [u64; 100],
}

impl Default for DetectEngine {
    fn default() -> Self {
        Self::new(DetectorConfig::default())
    }
}

impl DetectEngine {
    pub fn new(cfg: DetectorConfig) -> Self {
        Self {
            cfg,
            next_id: 1,
            warmed_up: false,
            saw_any_synack: false,
            capture_mode: CaptureVisibility::Bidirectional,
            syn_cusum_s: 0.0,
            avg_tcp_rate: 0.0,
            syn_det: DetectorSlot::new(IncidentKind::SynFlood),
            rst_det: DetectorSlot::new(IncidentKind::RstStorm),
            retx_det: DetectorSlot::new(IncidentKind::RetransmitSpike),
            burst_det: DetectorSlot::new(IncidentKind::Microburst),
            drop_det: DetectorSlot::new(IncidentKind::CaptureDrop),
            emitted: Vec::new(),
            active_sec_us: None,
            cur_win: WindowTick::empty_at(0),
            ms_bytes: [0u64; 1_000],
            ten_ms_bytes: [0u64; 100],
        }
    }

    pub fn config(&self) -> &DetectorConfig {
        &self.cfg
    }

    pub fn capture_mode(&self) -> CaptureVisibility {
        self.capture_mode
    }

    pub fn warmed_up(&self) -> bool {
        self.warmed_up
    }

    /// Accumulates one parsed packet + [`FlowOutcome`] inside the writer loop (0 allocations).
    pub fn push_packet(&mut self, meta: &PacketMeta, flow: &FlowOutcome) {
        let sec_us = (meta.ts_us / 1_000_000) * 1_000_000;
        self.advance_to_second(sec_us);

        let w = &mut self.cur_win;
        w.packets = w.packets.saturating_add(1);
        w.bytes = w.bytes.saturating_add(u64::from(meta.wire_len));

        let ms = ((meta.ts_us % 1_000_000) / 1_000) as usize;
        let tms = ms / 10;
        self.ms_bytes[ms] = self.ms_bytes[ms].saturating_add(u64::from(meta.wire_len));
        self.ten_ms_bytes[tms] = self.ten_ms_bytes[tms].saturating_add(u64::from(meta.wire_len));
        w.burst_offenders
            .increment(flow.flow_id, meta.dst_ip, u64::from(meta.wire_len));

        if meta.proto == 6 {
            w.tcp_pkts = w.tcp_pkts.saturating_add(1);
            let is_syn = (meta.tcp_flags & 0x02) != 0;
            let is_ack = (meta.tcp_flags & 0x10) != 0;
            let is_fin = (meta.tcp_flags & 0x01) != 0;
            let is_rst = (meta.tcp_flags & 0x04) != 0;

            if is_syn && !is_ack {
                w.syn = w.syn.saturating_add(1);
                w.syn_offenders.increment(meta.src_ip, meta.src_ip, 1);
            } else if is_syn && is_ack {
                w.syn_ack = w.syn_ack.saturating_add(1);
                self.saw_any_synack = true;
            }
            if flow.handshake_completed_now {
                w.handshake_completed = w.handshake_completed.saturating_add(1);
                w.syn_offenders.decrement_sat(meta.src_ip, 1);
            }
            if is_fin {
                w.fin = w.fin.saturating_add(1);
            }
            if is_rst {
                w.rst = w.rst.saturating_add(1);
                w.rst_offenders.increment(meta.src_ip, meta.src_ip, 1);
            }

            if !is_rst && meta.payload_len > 0 {
                w.tcp_data_pkts = w.tcp_data_pkts.saturating_add(1);
                w.tcp_payload_bytes = w
                    .tcp_payload_bytes
                    .saturating_add(u64::from(meta.payload_len));
            }

            // Exclude keepalives and OOO explicitly (`D14` §E.3): ANY_RETX_MASK covers RETX|FAST_RETX|SPURIOUS.
            if (flow.derived_flags & derived_flags::ANY_RETX_MASK) != 0 {
                w.retx_pkts = w.retx_pkts.saturating_add(1);
                let retx_b = u64::from(meta.payload_len);
                w.retx_bytes = w.retx_bytes.saturating_add(retx_b);
                w.retx_offenders
                    .increment(flow.flow_id, meta.src_ip, retx_b.max(1));
            }
        }
    }

    /// Attributes capture/ring drops to second `ts_us`.
    pub fn push_drops(&mut self, ts_us: u64, drops: u32) {
        if drops == 0 {
            return;
        }
        let sec_us = (ts_us / 1_000_000) * 1_000_000;
        self.advance_to_second(sec_us);
        self.cur_win.drops = self.cur_win.drops.saturating_add(drops);
    }

    fn advance_to_second(&mut self, sec_us: u64) {
        match self.active_sec_us {
            None => {
                self.active_sec_us = Some(sec_us);
                self.cur_win = WindowTick::empty_at(sec_us);
            }
            Some(cur) if sec_us <= cur => {}
            Some(cur) => {
                self.cur_win.peak_1ms_bytes = self.ms_bytes.iter().copied().max().unwrap_or(0);
                self.cur_win.peak_10ms_bytes = self.ten_ms_bytes.iter().copied().max().unwrap_or(0);
                let finished = std::mem::replace(&mut self.cur_win, WindowTick::empty_at(sec_us));
                self.ms_bytes.fill(0);
                self.ten_ms_bytes.fill(0);
                self.step_window(finished);

                // Flush quiet seconds across idle gaps (capped at cooldown + 2 so long pauses settle cleanly)
                let gap_secs = ((sec_us - cur) / 1_000_000).saturating_sub(1);
                let quiet_steps = gap_secs.min(self.cfg.cooldown_secs + 2);
                for g in 1..=quiet_steps {
                    self.step_window(WindowTick::empty_at(cur + g * 1_000_000));
                }
                self.active_sec_us = Some(sec_us);
            }
        }
    }

    /// Advances all 5 detector state machines over one completed `1 s` [`WindowTick`].
    pub fn step_window(&mut self, w: WindowTick) {
        if w.syn_ack > 0 {
            self.saw_any_synack = true;
        }
        if !self.saw_any_synack && w.syn > 15 {
            self.capture_mode = CaptureVisibility::UnidirectionalDegraded;
        } else if self.saw_any_synack {
            self.capture_mode = CaptureVisibility::Bidirectional;
        }

        // Update normalized CUSUM ONLY when SynFlood detector is NOT blocking baseline updates
        let syn_baseline_writable = matches!(
            self.syn_det.phase,
            MachinePhase::Warmup | MachinePhase::Normal
        );
        let denom = self.avg_tcp_rate.max(self.cfg.cusum_n_min);
        let surplus_f =
            (f64::from(w.syn)) - self.cfg.cusum_alpha_bal * f64::from(w.fin.saturating_add(w.rst));
        let z = if denom > 0.0 { surplus_f / denom } else { 0.0 };
        self.syn_cusum_s = (self.syn_cusum_s + (z - self.cfg.cusum_kappa)).clamp(0.0, 50.0);
        if syn_baseline_writable {
            self.avg_tcp_rate = if self.avg_tcp_rate == 0.0 {
                f64::from(w.tcp_pkts)
            } else {
                0.85 * self.avg_tcp_rate + 0.15 * f64::from(w.tcp_pkts)
            };
        }

        let cooldown_secs = self.cfg.cooldown_secs;
        let mb_cooldown_secs = self.cfg.microburst_cooldown_secs;

        // 1. SynFlood evaluation
        let syn_sig = self.eval_syn(&w);
        self.advance_slot(DetectorKindTag::Syn, &w, syn_sig, cooldown_secs);

        // 2. RstStorm evaluation
        let rst_sig = self.eval_rst(&w);
        self.advance_slot(DetectorKindTag::Rst, &w, rst_sig, cooldown_secs);

        // 3. RetransmitSpike evaluation
        let retx_sig = self.eval_retx(&w);
        self.advance_slot(DetectorKindTag::Retx, &w, retx_sig, cooldown_secs);

        // 4. Microburst evaluation (1-tick entry)
        let burst_sig = self.eval_microburst(&w);
        self.advance_slot(DetectorKindTag::Burst, &w, burst_sig, mb_cooldown_secs);

        // 5. CaptureDrop marker evaluation (1-tick immediate)
        let drop_sig = EvalSignal {
            metric_val: f64::from(w.drops),
            baseline_sample: 0.0,
            baseline_median: 0.0,
            threshold_val: f64::from(self.cfg.drops_floor),
            enter: w.drops >= self.cfg.drops_floor,
            exit_ready: w.drops == 0,
            severity: if w.drops >= 100 {
                Severity::Crit
            } else {
                Severity::Warn
            },
            mode: self.capture_mode,
            offenders: &w.burst_offenders,
            offenders_are_flow: false,
            note: format!("{} ring/kernel drops in 1 s window", w.drops),
        };
        self.advance_slot(DetectorKindTag::Drop, &w, drop_sig, cooldown_secs);

        if self.syn_det.stats.len() >= self.cfg.warmup_secs {
            self.warmed_up = true;
        }
    }

    fn eval_syn<'a>(&mut self, w: &'a WindowTick) -> EvalSignal<'a> {
        let uncompleted = w.syn.saturating_sub(w.handshake_completed);
        let completion_ratio = if w.syn > 0 {
            (f64::from(w.handshake_completed) / f64::from(w.syn)).clamp(0.0, 1.0)
        } else {
            1.0
        };
        let surplus = w.syn.saturating_sub(w.fin.saturating_add(w.rst));
        let stats_opt = self.syn_det.stats.median_and_mad(self.cfg.warmup_secs);
        let bidirectional = self.saw_any_synack;

        match stats_opt {
            None => {
                // Warmup emergency floor
                let emergency = (bidirectional && uncompleted >= 150 && completion_ratio < 0.25)
                    || (w.syn >= self.cfg.syn_warmup_floor
                        && surplus >= self.cfg.syn_warmup_floor / 2);
                EvalSignal {
                    metric_val: f64::from(uncompleted),
                    baseline_sample: f64::from(uncompleted),
                    baseline_median: 0.0,
                    threshold_val: f64::from(self.cfg.syn_warmup_floor),
                    enter: emergency,
                    exit_ready: !emergency,
                    severity: Severity::Crit,
                    mode: CaptureVisibility::WarmupFloor,
                    offenders: &w.syn_offenders,
                    offenders_are_flow: false,
                    note: format!(
                        "warmup emergency SYN surplus={} (completion={:.0}%)",
                        uncompleted,
                        completion_ratio * 100.0
                    ),
                }
            }
            Some((med, mad)) => {
                let sigma = mad.max(self.cfg.syn_sigma_floor);
                let mad_thresh = med + self.cfg.syn_mad_k * sigma;
                if bidirectional {
                    let enter = uncompleted >= self.cfg.syn_uncompleted_floor
                        && completion_ratio < self.cfg.syn_completion_max_ratio
                        && (self.syn_cusum_s > self.cfg.cusum_enter
                            || f64::from(w.syn) > mad_thresh);
                    let exit = uncompleted < self.cfg.syn_exit_uncompleted
                        || completion_ratio > self.cfg.syn_exit_completion;
                    let sev = if uncompleted > 500 || completion_ratio < 0.10 {
                        Severity::Crit
                    } else {
                        Severity::Warn
                    };
                    EvalSignal {
                        metric_val: f64::from(uncompleted),
                        baseline_sample: f64::from(uncompleted),
                        baseline_median: med,
                        threshold_val: mad_thresh.max(f64::from(self.cfg.syn_uncompleted_floor)),
                        enter,
                        exit_ready: exit,
                        severity: sev,
                        mode: CaptureVisibility::Bidirectional,
                        offenders: &w.syn_offenders,
                        offenders_are_flow: false,
                        note: format!(
                            "uncompleted SYN={uncompleted}/s, completion={:.1}%, CUSUM S+={:.2}",
                            completion_ratio * 100.0,
                            self.syn_cusum_s
                        ),
                    }
                } else {
                    let enter = w.syn >= self.cfg.syn_degraded_floor
                        && self.syn_cusum_s > self.cfg.cusum_degraded_enter;
                    let exit = w.syn < self.cfg.syn_degraded_floor / 2
                        || self.syn_cusum_s < self.cfg.cusum_exit;
                    EvalSignal {
                        metric_val: f64::from(w.syn),
                        baseline_sample: f64::from(w.syn),
                        baseline_median: med,
                        threshold_val: f64::from(self.cfg.syn_degraded_floor),
                        enter,
                        exit_ready: exit,
                        severity: if w.syn > 500 {
                            Severity::Crit
                        } else {
                            Severity::Warn
                        },
                        mode: CaptureVisibility::UnidirectionalDegraded,
                        offenders: &w.syn_offenders,
                        offenders_are_flow: false,
                        note: format!(
                            "one-way capture degraded: SYN={}/s, CUSUM S+={:.2}",
                            w.syn, self.syn_cusum_s
                        ),
                    }
                }
            }
        }
    }

    fn eval_rst<'a>(&mut self, w: &'a WindowTick) -> EvalSignal<'a> {
        let rst_ratio = f64::from(w.rst) / f64::from(w.tcp_pkts.max(1));
        match self.rst_det.stats.median_and_mad(self.cfg.warmup_secs) {
            None => {
                let emergency =
                    w.rst >= self.cfg.rst_warmup_floor && rst_ratio > self.cfg.rst_min_ratio;
                EvalSignal {
                    metric_val: f64::from(w.rst),
                    baseline_sample: f64::from(w.rst),
                    baseline_median: 0.0,
                    threshold_val: f64::from(self.cfg.rst_warmup_floor),
                    enter: emergency,
                    exit_ready: !emergency,
                    severity: Severity::Crit,
                    mode: CaptureVisibility::WarmupFloor,
                    offenders: &w.rst_offenders,
                    offenders_are_flow: false,
                    note: format!("warmup RST={}/s (ratio={:.1}%)", w.rst, rst_ratio * 100.0),
                }
            }
            Some((med, mad)) => {
                let sigma = mad.max(self.cfg.rst_sigma_floor);
                let enter_thresh =
                    (med + self.cfg.rst_mad_enter_k * sigma).max(f64::from(self.cfg.rst_floor));
                let exit_thresh = med + self.cfg.rst_mad_exit_k * sigma;
                let enter = w.rst >= self.cfg.rst_floor
                    && rst_ratio > self.cfg.rst_min_ratio
                    && f64::from(w.rst) > med + self.cfg.rst_mad_enter_k * sigma;
                let exit = w.rst < self.cfg.rst_exit_floor || f64::from(w.rst) < exit_thresh;
                let sev = if w.rst > 150 || rst_ratio > 0.40 {
                    Severity::Crit
                } else {
                    Severity::Warn
                };
                EvalSignal {
                    metric_val: f64::from(w.rst),
                    baseline_sample: f64::from(w.rst),
                    baseline_median: med,
                    threshold_val: enter_thresh,
                    enter,
                    exit_ready: exit,
                    severity: sev,
                    mode: self.capture_mode,
                    offenders: &w.rst_offenders,
                    offenders_are_flow: false,
                    note: format!("RST={}/s ({:.1}% of TCP pkts)", w.rst, rst_ratio * 100.0),
                }
            }
        }
    }

    fn eval_retx<'a>(&mut self, w: &'a WindowTick) -> EvalSignal<'a> {
        let byte_ratio = if w.tcp_payload_bytes > 0 {
            (w.retx_bytes as f64) / (w.tcp_payload_bytes as f64)
        } else {
            0.0
        };
        let pkt_ratio = if w.tcp_data_pkts > 0 {
            f64::from(w.retx_pkts) / f64::from(w.tcp_data_pkts)
        } else {
            0.0
        };
        let activity_ok = w.tcp_payload_bytes >= self.cfg.retx_min_payload_bytes
            || w.tcp_data_pkts >= self.cfg.retx_min_data_pkts;

        match self.retx_det.stats.median_and_mad(self.cfg.warmup_secs) {
            None => {
                let emergency = w.tcp_payload_bytes >= self.cfg.retx_warmup_min_bytes
                    && byte_ratio > self.cfg.retx_warmup_byte_ratio;
                EvalSignal {
                    metric_val: byte_ratio,
                    baseline_sample: w.retx_bytes as f64,
                    baseline_median: 0.0,
                    threshold_val: self.cfg.retx_warmup_byte_ratio,
                    enter: emergency,
                    exit_ready: !emergency,
                    severity: Severity::Crit,
                    mode: CaptureVisibility::WarmupFloor,
                    offenders: &w.retx_offenders,
                    offenders_are_flow: true,
                    note: format!(
                        "warmup {:.1}% payload bytes retransmitted ({} B)",
                        byte_ratio * 100.0,
                        w.retx_bytes
                    ),
                }
            }
            Some((med, mad)) => {
                let sigma = mad.max(self.cfg.retx_sigma_floor_bytes);
                let mad_bytes_thresh = med + self.cfg.retx_mad_k * sigma;
                let ratio_hit = byte_ratio > self.cfg.retx_enter_byte_ratio
                    || pkt_ratio > self.cfg.retx_enter_pkt_ratio;
                let enter = activity_ok && ratio_hit && (w.retx_bytes as f64) > mad_bytes_thresh;
                let exit = byte_ratio < self.cfg.retx_exit_byte_ratio
                    && pkt_ratio < self.cfg.retx_exit_pkt_ratio;
                let sev = if byte_ratio > 0.15 {
                    Severity::Crit
                } else {
                    Severity::Warn
                };
                EvalSignal {
                    metric_val: byte_ratio,
                    baseline_sample: w.retx_bytes as f64,
                    baseline_median: med / (w.tcp_payload_bytes.max(1) as f64),
                    threshold_val: self.cfg.retx_enter_byte_ratio,
                    enter,
                    exit_ready: exit,
                    severity: sev,
                    mode: self.capture_mode,
                    offenders: &w.retx_offenders,
                    offenders_are_flow: true,
                    note: format!(
                        "{:.1}% payload bytes retx ({:.1}% of data pkts, {} B)",
                        byte_ratio * 100.0,
                        pkt_ratio * 100.0,
                        w.retx_bytes
                    ),
                }
            }
        }
    }

    fn eval_microburst<'a>(&self, w: &'a WindowTick) -> EvalSignal<'a> {
        let mean_10ms = (w.bytes as f64) / 100.0;
        let mean_1ms = (w.bytes as f64) / 1_000.0;
        let hit_10ms = w.peak_10ms_bytes >= self.cfg.microburst_10ms_min_bytes
            && (w.peak_10ms_bytes as f64) > self.cfg.microburst_10ms_ratio * mean_10ms.max(1.0);
        let hit_1ms = w.peak_1ms_bytes >= self.cfg.microburst_1ms_min_bytes
            && (w.peak_1ms_bytes as f64) > self.cfg.microburst_1ms_ratio * mean_1ms.max(1.0);
        let enter = hit_10ms || hit_1ms;
        let peak_val = (w.peak_10ms_bytes as f64).max(w.peak_1ms_bytes as f64);
        let ratio_10 = (w.peak_10ms_bytes as f64) / mean_10ms.max(1.0);
        let correlated_loss = w.retx_bytes > 0 || w.drops > 0;
        let severity = if !correlated_loss {
            Severity::Info
        } else if w.drops > 0 || ratio_10 > 15.0 {
            Severity::Crit
        } else {
            Severity::Warn
        };
        EvalSignal {
            metric_val: peak_val,
            baseline_sample: mean_10ms,
            baseline_median: mean_10ms,
            threshold_val: (self.cfg.microburst_10ms_ratio * mean_10ms)
                .max(self.cfg.microburst_10ms_min_bytes as f64),
            enter,
            exit_ready: !enter,
            severity,
            mode: self.capture_mode,
            offenders: &w.burst_offenders,
            offenders_are_flow: true,
            note: format!(
                "peak_10ms={} B ({ratio_10:.1}x mean), peak_1ms={} B",
                w.peak_10ms_bytes, w.peak_1ms_bytes
            ),
        }
    }

    fn advance_slot(
        &mut self,
        tag: DetectorKindTag,
        w: &WindowTick,
        sig: EvalSignal<'_>,
        cooldown_secs: u64,
    ) {
        let slot = match tag {
            DetectorKindTag::Syn => &mut self.syn_det,
            DetectorKindTag::Rst => &mut self.rst_det,
            DetectorKindTag::Retx => &mut self.retx_det,
            DetectorKindTag::Burst => &mut self.burst_det,
            DetectorKindTag::Drop => &mut self.drop_det,
        };
        let req_m = match tag {
            DetectorKindTag::Burst | DetectorKindTag::Drop => 1,
            _ => self.cfg.m_enter_secs.max(1),
        };

        let update_baseline = |s: &mut DetectorSlot| {
            s.stats.push(sig.baseline_sample);
        };

        match slot.phase {
            MachinePhase::Warmup | MachinePhase::Normal => {
                if sig.enter {
                    if req_m == 1 {
                        let id = self.next_id;
                        self.next_id += 1;
                        let mut off = SpaceSavingTopK::new();
                        off.merge(sig.offenders);
                        slot.active = Some(ActiveIncidentState {
                            id,
                            kind: slot.kind,
                            severity: sig.severity,
                            start_ts_us: w.ts_us,
                            end_ts_us: w.ts_us + 999_999,
                            peak_ts_us: w.ts_us,
                            peak_value: sig.metric_val,
                            threshold_value: sig.threshold_val,
                            baseline_median: sig.baseline_median,
                            capture_mode: sig.mode,
                            offenders: off,
                            offenders_are_flow: sig.offenders_are_flow,
                            extra_note: sig.note,
                        });
                        slot.phase = MachinePhase::Active;
                    } else {
                        slot.pending_count = 1;
                        slot.pending_start_ts_us = w.ts_us;
                        slot.pending_peak_val = sig.metric_val;
                        slot.pending_thresh = sig.threshold_val;
                        slot.pending_baseline = sig.baseline_median;
                        slot.pending_sev = sig.severity;
                        slot.pending_mode = sig.mode;
                        slot.pending_offenders = sig.offenders.clone();
                        slot.pending_note = sig.note;
                        slot.phase = MachinePhase::Pending;
                    }
                } else {
                    update_baseline(slot);
                    if slot.stats.len() >= self.cfg.warmup_secs {
                        slot.phase = MachinePhase::Normal;
                    }
                }
            }
            MachinePhase::Pending => {
                if sig.enter {
                    slot.pending_count += 1;
                    slot.pending_peak_val = slot.pending_peak_val.max(sig.metric_val);
                    slot.pending_sev = slot.pending_sev.max(sig.severity);
                    slot.pending_offenders.merge(sig.offenders);
                    if slot.pending_count >= req_m {
                        let id = self.next_id;
                        self.next_id += 1;
                        let off = std::mem::take(&mut slot.pending_offenders);
                        let note = if sig.note.is_empty() {
                            std::mem::take(&mut slot.pending_note)
                        } else {
                            sig.note
                        };
                        slot.active = Some(ActiveIncidentState {
                            id,
                            kind: slot.kind,
                            severity: slot.pending_sev,
                            start_ts_us: slot.pending_start_ts_us,
                            end_ts_us: w.ts_us + 999_999,
                            peak_ts_us: w.ts_us,
                            peak_value: slot.pending_peak_val,
                            threshold_value: slot.pending_thresh,
                            baseline_median: slot.pending_baseline,
                            capture_mode: slot.pending_mode,
                            offenders: off,
                            offenders_are_flow: sig.offenders_are_flow,
                            extra_note: note,
                        });
                        slot.clear_pending();
                        slot.phase = MachinePhase::Active;
                    }
                } else {
                    slot.clear_pending();
                    slot.phase = if slot.stats.len() >= self.cfg.warmup_secs {
                        MachinePhase::Normal
                    } else {
                        MachinePhase::Warmup
                    };
                    update_baseline(slot);
                }
            }
            MachinePhase::Active => {
                if !sig.exit_ready {
                    if let Some(act) = slot.active.as_mut() {
                        act.end_ts_us = act.end_ts_us.max(w.ts_us + 999_999);
                        act.severity = act.severity.max(sig.severity);
                        if sig.metric_val > act.peak_value {
                            act.peak_value = sig.metric_val;
                            act.peak_ts_us = w.ts_us;
                            act.extra_note = sig.note;
                        }
                        act.offenders.merge(sig.offenders);
                    }
                } else if cooldown_secs == 0 {
                    if let Some(act) = slot.active.take() {
                        self.emitted.push(finalize_incident(act));
                    }
                    slot.phase = if slot.stats.len() >= self.cfg.warmup_secs {
                        MachinePhase::Normal
                    } else {
                        MachinePhase::Warmup
                    };
                } else {
                    slot.cooldown_left = cooldown_secs;
                    slot.phase = MachinePhase::Cooldown;
                }
            }
            MachinePhase::Cooldown => {
                if !sig.exit_ready || sig.enter {
                    if let Some(act) = slot.active.as_mut() {
                        act.end_ts_us = act.end_ts_us.max(w.ts_us + 999_999);
                        act.severity = act.severity.max(sig.severity);
                        if sig.metric_val > act.peak_value {
                            act.peak_value = sig.metric_val;
                            act.peak_ts_us = w.ts_us;
                            act.extra_note = sig.note;
                        }
                        act.offenders.merge(sig.offenders);
                    }
                    slot.cooldown_left = 0;
                    slot.phase = MachinePhase::Active;
                } else {
                    slot.cooldown_left = slot.cooldown_left.saturating_sub(1);
                    if slot.cooldown_left == 0 {
                        if let Some(act) = slot.active.take() {
                            self.emitted.push(finalize_incident(act));
                        }
                        slot.phase = if slot.stats.len() >= self.cfg.warmup_secs {
                            MachinePhase::Normal
                        } else {
                            MachinePhase::Warmup
                        };
                    }
                }
            }
        }
    }

    /// Snapshots all finalized + currently active incidents sorted chronologically by `start_ts_us`.
    pub fn snapshot_incidents(&self) -> Vec<IncidentRecord> {
        let mut out = self.emitted.clone();
        for s in [
            &self.syn_det,
            &self.rst_det,
            &self.retx_det,
            &self.burst_det,
            &self.drop_det,
        ] {
            if let Some(act) = &s.active {
                out.push(finalize_incident(act.clone()));
            }
        }
        out.sort_unstable_by(|a, b| {
            a.start_ts_us
                .cmp(&b.start_ts_us)
                .then_with(|| a.id.cmp(&b.id))
        });
        out
    }

    /// Flushes final packet window and returns all detected incidents sorted by `start_ts_us`.
    pub fn finish(mut self) -> Vec<IncidentRecord> {
        if let Some(cur) = self.active_sec_us.take() {
            self.cur_win.peak_1ms_bytes = self.ms_bytes.iter().copied().max().unwrap_or(0);
            self.cur_win.peak_10ms_bytes = self.ten_ms_bytes.iter().copied().max().unwrap_or(0);
            let last = std::mem::replace(&mut self.cur_win, WindowTick::empty_at(cur));
            self.step_window(last);
        }
        for s in [
            &mut self.syn_det,
            &mut self.rst_det,
            &mut self.retx_det,
            &mut self.burst_det,
            &mut self.drop_det,
        ] {
            if let Some(act) = s.active.take() {
                self.emitted.push(finalize_incident(act));
            }
        }
        self.emitted.sort_unstable_by(|a, b| {
            a.start_ts_us
                .cmp(&b.start_ts_us)
                .then_with(|| a.id.cmp(&b.id))
        });
        self.emitted
    }
}

#[derive(Clone, Copy)]
enum DetectorKindTag {
    Syn,
    Rst,
    Retx,
    Burst,
    Drop,
}

fn finalize_incident(act: ActiveIncidentState) -> IncidentRecord {
    let offenders = act.offenders.top_entries(5, act.offenders_are_flow);
    let top_str = if let Some(first) = offenders.first() {
        if first.is_flow_id {
            format!(
                "; top flow #{} ({}, {})",
                first.key,
                Ipv4Addr::from(first.ip_u32),
                first.count
            )
        } else {
            format!(
                "; top IP {} ({})",
                Ipv4Addr::from(first.ip_u32),
                first.count
            )
        }
    } else {
        String::new()
    };
    let summary = format!(
        "[{}] {} ({}; heuristic marker, not attack attribution){}",
        act.severity.as_str(),
        act.extra_note,
        act.capture_mode.as_str(),
        top_str
    );

    IncidentRecord {
        id: act.id,
        kind: act.kind,
        severity: act.severity,
        start_ts_us: act.start_ts_us,
        end_ts_us: act.end_ts_us.max(act.start_ts_us),
        peak_ts_us: act
            .peak_ts_us
            .clamp(act.start_ts_us, act.end_ts_us.max(act.start_ts_us)),
        peak_value: act.peak_value,
        threshold_value: act.threshold_value,
        baseline_median: act.baseline_median,
        capture_mode: act.capture_mode,
        offenders,
        summary,
    }
}

/// Persists incidents + detector metadata into `<segment>.ninc` with CRC32C footer.
pub fn write_ninc(
    path: &Path,
    incidents: &[IncidentRecord],
    mode: CaptureVisibility,
    warmed_up: bool,
) -> Result<u64, StoreError> {
    let count = u32::try_from(incidents.len())
        .map_err(|_| StoreError::CorruptLayout("ninc incident count overflow"))?;
    let mut buf = Vec::with_capacity(24 + incidents.len() * 128);
    buf.extend_from_slice(&NINC_MAGIC);
    buf.extend_from_slice(&NINC_VERSION.to_le_bytes());
    buf.push(mode as u8);
    buf.push(u8::from(warmed_up));
    buf.extend_from_slice(&count.to_le_bytes());
    buf.extend_from_slice(&[0u8; 4]);

    for inc in incidents {
        buf.extend_from_slice(&inc.id.to_le_bytes());
        buf.push(inc.kind as u8);
        buf.push(inc.severity as u8);
        buf.push(inc.capture_mode as u8);
        let off_len = inc.offenders.len().min(5) as u8;
        buf.push(off_len);
        buf.extend_from_slice(&inc.start_ts_us.to_le_bytes());
        buf.extend_from_slice(&inc.end_ts_us.to_le_bytes());
        buf.extend_from_slice(&inc.peak_ts_us.to_le_bytes());
        buf.extend_from_slice(&inc.peak_value.to_le_bytes());
        buf.extend_from_slice(&inc.threshold_value.to_le_bytes());
        buf.extend_from_slice(&inc.baseline_median.to_le_bytes());
        for o in inc.offenders.iter().take(5) {
            buf.extend_from_slice(&o.key.to_le_bytes());
            buf.extend_from_slice(&o.ip_u32.to_le_bytes());
            buf.extend_from_slice(&o.count.to_le_bytes());
            buf.push(u8::from(o.is_flow_id));
        }
        let sum_bytes = inc.summary.as_bytes();
        let sum_len = u16::try_from(sum_bytes.len().min(1024))
            .map_err(|_| StoreError::CorruptLayout("ninc summary overflow"))?;
        buf.extend_from_slice(&sum_len.to_le_bytes());
        buf.extend_from_slice(&sum_bytes[..usize::from(sum_len)]);
    }

    let crc = crc32c::crc32c(&buf);
    buf.extend_from_slice(&crc.to_le_bytes());

    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)?;
    file.write_all(&buf)?;
    file.sync_data()?;
    Ok(buf.len() as u64)
}

pub fn read_ninc(
    path: &Path,
) -> Result<(Vec<IncidentRecord>, CaptureVisibility, bool), StoreError> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    if len > 64 * 1024 * 1024 {
        return Err(StoreError::CorruptLayout("ninc file exceeds 64 MiB"));
    }
    let mut raw = vec![0u8; len as usize];
    file.read_exact(&mut raw)?;
    decode_ninc_bytes(&raw)
}

pub fn decode_ninc_bytes(
    raw: &[u8],
) -> Result<(Vec<IncidentRecord>, CaptureVisibility, bool), StoreError> {
    if raw.len() < 20 {
        return Err(StoreError::Truncated("ninc shorter than header + crc"));
    }
    let split = raw.len() - 4;
    let expected_crc = u32::from_le_bytes(raw[split..].try_into().unwrap_or([0; 4]));
    if crc32c::crc32c(&raw[..split]) != expected_crc {
        return Err(StoreError::CorruptLayout("ninc crc32c mismatch"));
    }
    if raw[0..4] != NINC_MAGIC {
        return Err(StoreError::InvalidFileMagic(
            raw[0..4].try_into().unwrap_or([0; 4]),
        ));
    }
    let ver = u16::from_le_bytes(raw[4..6].try_into().unwrap_or([0; 2]));
    if ver != NINC_VERSION {
        return Err(StoreError::UnsupportedVersion(ver));
    }
    let mode = CaptureVisibility::from_u8(raw[6])
        .ok_or(StoreError::CorruptLayout("invalid capture mode"))?;
    let warmed = raw[7] != 0;
    let count = u32::from_le_bytes(raw[8..12].try_into().unwrap_or([0; 4])) as usize;
    if count > 100_000 {
        return Err(StoreError::CorruptLayout("ninc count guard exceeded"));
    }

    let mut off = 16usize;
    let mut out = Vec::with_capacity(count.min(4096));
    let body = &raw[..split];
    for _ in 0..count {
        if off + 60 > body.len() {
            return Err(StoreError::Truncated("ninc incident body truncated"));
        }
        let u64_at = |o: usize| u64::from_le_bytes(body[o..o + 8].try_into().unwrap_or([0; 8]));
        let f64_at = |o: usize| f64::from_le_bytes(body[o..o + 8].try_into().unwrap_or([0; 8]));
        let id = u64_at(off);
        let kind = IncidentKind::from_u8(body[off + 8])
            .ok_or(StoreError::CorruptLayout("invalid incident kind"))?;
        let severity = Severity::from_u8(body[off + 9])
            .ok_or(StoreError::CorruptLayout("invalid severity"))?;
        let inc_mode = CaptureVisibility::from_u8(body[off + 10])
            .ok_or(StoreError::CorruptLayout("invalid incident capture_mode"))?;
        let off_len = usize::from(body[off + 11]);
        if off_len > 5 {
            return Err(StoreError::CorruptLayout("invalid offender count"));
        }
        let start_ts_us = u64_at(off + 12);
        let end_ts_us = u64_at(off + 20);
        let peak_ts_us = u64_at(off + 28);
        let peak_value = f64_at(off + 36);
        let threshold_value = f64_at(off + 44);
        let baseline_median = f64_at(off + 52);
        off += 60;

        let mut offenders = Vec::with_capacity(off_len);
        for _ in 0..off_len {
            if off + 17 > body.len() {
                return Err(StoreError::Truncated("ninc offender truncated"));
            }
            let key = u32::from_le_bytes(body[off..off + 4].try_into().unwrap_or([0; 4]));
            let ip_u32 = u32::from_le_bytes(body[off + 4..off + 8].try_into().unwrap_or([0; 4]));
            let cnt = u64::from_le_bytes(body[off + 8..off + 16].try_into().unwrap_or([0; 8]));
            let is_flow_id = body[off + 16] != 0;
            off += 17;
            offenders.push(OffenderEntry {
                key,
                ip_u32,
                count: cnt,
                is_flow_id,
            });
        }
        if off + 2 > body.len() {
            return Err(StoreError::Truncated("ninc summary length truncated"));
        }
        let sum_len = usize::from(u16::from_le_bytes(
            body[off..off + 2].try_into().unwrap_or([0; 2]),
        ));
        off += 2;
        if off + sum_len > body.len() {
            return Err(StoreError::Truncated("ninc summary string truncated"));
        }
        let summary = String::from_utf8(body[off..off + sum_len].to_vec())
            .map_err(|_| StoreError::CorruptLayout("non-utf8 incident summary"))?;
        off += sum_len;

        out.push(IncidentRecord {
            id,
            kind,
            severity,
            start_ts_us,
            end_ts_us,
            peak_ts_us,
            peak_value,
            threshold_value,
            baseline_median,
            capture_mode: inc_mode,
            offenders,
            summary,
        });
    }

    if off != body.len() {
        return Err(StoreError::CorruptLayout("trailing bytes in ninc"));
    }
    Ok((out, mode, warmed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn robust_stats_immune_to_outliers_and_freezes() {
        let mut r = RollingRobustStats::new();
        for v in [10.0, 12.0, 11.0, 9.0, 13.0, 99999.0] {
            r.push(v);
        }
        let (med, mad_s) = r.median_and_mad(5).unwrap();
        assert!((med - 11.5).abs() < 0.01);
        assert!(mad_s < 5.0);
    }

    #[test]
    fn ninc_roundtrips_and_rejects_corruption() {
        let inc = vec![IncidentRecord {
            id: 1,
            kind: IncidentKind::SynFlood,
            severity: Severity::Crit,
            start_ts_us: 1_000_000,
            end_ts_us: 5_000_000,
            peak_ts_us: 3_000_000,
            peak_value: 600.0,
            threshold_value: 150.0,
            baseline_median: 5.0,
            capture_mode: CaptureVisibility::Bidirectional,
            offenders: vec![OffenderEntry {
                key: 0xCB007105,
                ip_u32: 0xCB007105,
                count: 1500,
                is_flow_id: false,
            }],
            summary: "test syn flood".to_string(),
        }];
        let p = std::env::temp_dir().join(format!("nc_ninc_t_{}.ninc", std::process::id()));
        write_ninc(&p, &inc, CaptureVisibility::Bidirectional, true).unwrap();
        let (dec, mode, warmed) = read_ninc(&p).unwrap();
        assert_eq!(dec, inc);
        assert_eq!(mode, CaptureVisibility::Bidirectional);
        assert!(warmed);
        let mut raw = std::fs::read(&p).unwrap();
        raw[10] ^= 1;
        assert!(decode_ninc_bytes(&raw).is_err());
        let _ = std::fs::remove_file(p);
    }

    proptest! {
        #[test]
        fn arbitrary_metric_streams_preserve_state_invariants(
            pkts in prop::collection::vec(0u32..5_000, 1..150),
            syns in prop::collection::vec(0u32..800, 1..150),
            rsts in prop::collection::vec(0u32..300, 1..150),
            retx_b in prop::collection::vec(0u64..200_000, 1..150),
            drops in prop::collection::vec(0u32..50, 1..150),
        ) {
            let n = pkts.len().min(syns.len()).min(rsts.len()).min(retx_b.len()).min(drops.len());
            let mut eng = DetectEngine::default();
            for i in 0..n {
                let mut w = WindowTick::empty_at(1_766_534_400_000_000 + (i as u64) * 1_000_000);
                w.packets = pkts[i].max(syns[i] + rsts[i]);
                w.bytes = u64::from(w.packets) * 200;
                w.tcp_pkts = w.packets;
                w.tcp_data_pkts = w.packets / 2;
                w.tcp_payload_bytes = u64::from(w.tcp_data_pkts) * 200;
                w.syn = syns[i];
                w.syn_ack = syns[i] / 2;
                w.handshake_completed = syns[i] / 4;
                w.rst = rsts[i];
                w.retx_bytes = retx_b[i].min(w.tcp_payload_bytes);
                w.retx_pkts = (w.retx_bytes / 200) as u32;
                w.drops = drops[i];
                w.peak_1ms_bytes = w.bytes / 10;
                w.peak_10ms_bytes = w.bytes / 4;
                eng.step_window(w);
            }
            let incs = eng.finish();
            for inc in &incs {
                prop_assert!(inc.end_ts_us >= inc.start_ts_us);
                prop_assert!(!inc.peak_value.is_nan() && inc.peak_value.is_finite());
                prop_assert!(!inc.threshold_value.is_nan() && inc.threshold_value.is_finite());
                prop_assert!(!inc.baseline_median.is_nan() && inc.baseline_median.is_finite());
            }
            // Same IncidentKind incidents emitted sequentially must never overlap
            for kind in [
                IncidentKind::SynFlood,
                IncidentKind::RstStorm,
                IncidentKind::RetransmitSpike,
                IncidentKind::Microburst,
                IncidentKind::CaptureDrop,
            ] {
                let mut per_kind: Vec<&IncidentRecord> = incs.iter().filter(|x| x.kind == kind).collect();
                per_kind.sort_unstable_by_key(|x| x.start_ts_us);
                for pair in per_kind.windows(2) {
                    prop_assert!(pair[0].end_ts_us < pair[1].start_ts_us);
                }
            }
        }
    }
}
