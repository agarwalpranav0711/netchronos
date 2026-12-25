//! Normalized 5-tuple TCP/IPv4 flow table and Wireshark-aligned behavioral analysis (`D04` §H).

use ahash::RandomState;
use hashbrown::HashMap;
use nc_parse::{PacketMeta, TcpOpts};
use std::collections::VecDeque;

pub const MAX_FLOWS_DEFAULT: usize = 262_144;
pub const FLOW_ARCHIVE_CAP_DEFAULT: usize = 65_536;
const OOO_FALLBACK_US: u64 = 3_000;
const OOO_MAX_US: u32 = 50_000;
const FAST_RETX_WINDOW_US: u64 = 20_000;
const PROBE_EXPIRE_US: u64 = 2_000_000;
const PORT_REUSE_IDLE_US: u64 = 1_000_000;
const DESYNC_GAP_BYTES: u32 = 0x4000_0000; // 1 GiB

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_ACK: u8 = 0x10;

/// Derived per-packet behavioral flags persisted in `.nchr` blocks.
pub mod derived_flags {
    pub const RETX: u8 = 1 << 0;
    pub const FAST_RETX: u8 = 1 << 1;
    pub const SPURIOUS: u8 = 1 << 2;
    pub const OOO: u8 = 1 << 3;
    pub const DUP_ACK: u8 = 1 << 4;
    pub const KEEPALIVE: u8 = 1 << 5;
    pub const CAPTURE_GAP: u8 = 1 << 6;
    pub const RESERVED: u8 = 1 << 7;

    pub const ANY_RETX_MASK: u8 = RETX | FAST_RETX | SPURIOUS;
}

/// Flow-level summary flags stored on `FlowSummary`.
pub mod flow_flags {
    pub const SEEN_DIR0: u8 = 1 << 0;
    pub const SEEN_DIR1: u8 = 1 << 1;
    pub const SAW_FIN: u8 = 1 << 2;
    pub const SAW_RST: u8 = 1 << 3;
    pub const CAPTURE_GAP: u8 = 1 << 4;
    pub const HANDSHAKE_RETX: u8 = 1 << 5;
    pub const HAS_IRTT: u8 = 1 << 6;
}

/// Bidirectional normalized 5-tuple key (`dir 0` has `(addr_lo, port_lo) <= (addr_hi, port_hi)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NormalizedFlowKey {
    pub addr_lo: u32,
    pub addr_hi: u32,
    pub port_lo: u16,
    pub port_hi: u16,
    pub proto: u8,
}

impl NormalizedFlowKey {
    /// Normalizes a 5-tuple and returns `(key, dir)` where `dir` is `0` or `1`.
    #[inline]
    pub const fn from_meta(meta: &PacketMeta) -> (Self, usize) {
        let is_lo = (meta.src_ip < meta.dst_ip)
            || (meta.src_ip == meta.dst_ip && meta.src_port <= meta.dst_port);
        if is_lo {
            (
                Self {
                    addr_lo: meta.src_ip,
                    addr_hi: meta.dst_ip,
                    port_lo: meta.src_port,
                    port_hi: meta.dst_port,
                    proto: meta.proto,
                },
                0,
            )
        } else {
            (
                Self {
                    addr_lo: meta.dst_ip,
                    addr_hi: meta.src_ip,
                    port_lo: meta.dst_port,
                    port_hi: meta.src_port,
                    proto: meta.proto,
                },
                1,
            )
        }
    }
}

/// RFC 1982 wraparound-safe strict less-than (`0 < b - a < 2^31`).
#[inline]
pub const fn seq_lt(a: u32, b: u32) -> bool {
    let d = b.wrapping_sub(a);
    d > 0 && d < 0x8000_0000
}

/// RFC 1982 wraparound-safe less-than-or-equal (`b - a < 2^31`).
#[inline]
pub const fn seq_le(a: u32, b: u32) -> bool {
    b.wrapping_sub(a) < 0x8000_0000
}

/// RFC 1982 wraparound-safe greater-than (`seq_lt(b, a)`).
#[inline]
pub const fn seq_gt(a: u32, b: u32) -> bool {
    seq_lt(b, a)
}

/// Behavioral classification for a single processed packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpPacketClass {
    Normal,
    KeepAlive,
    KeepAliveAck,
    ZeroWindowProbe,
    DupAck,
    FastRetransmit,
    SpuriousRetransmit,
    OutOfOrder,
    Retransmit,
}

/// Result returned for each packet ingested by `FlowTable::process`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowOutcome {
    pub flow_id: u32,
    pub dir: u8,
    pub class: TcpPacketClass,
    pub derived_flags: u8,
    pub rtt_sample_us: Option<u32>,
    pub handshake_completed_now: bool,
}

const DIR_INIT: u8 = 1 << 0;
const DIR_ACK_INIT: u8 = 1 << 1;
const DIR_LAST_KA: u8 = 1 << 2;
const DIR_HAS_PROBE: u8 = 1 << 3;
const DIR_PROBE_TAINTED: u8 = 1 << 4;
const DIR_HAS_TSVAL: u8 = 1 << 5;

/// Compact hot per-direction state (`56 B <= 64 B`).
#[derive(Debug, Clone, Copy, Default)]
pub struct DirState {
    pub max_seq_end: u32,
    pub last_ack: u32,
    pub rtt_probe_seq_end: u32,
    pub last_tsval: u32,
    pub max_seq_ts_us: u64,
    pub last_ack_ts_us: u64,
    pub rtt_probe_ts_us: u64,
    pub last_tsval_ts_us: u64,
    pub last_win: u16,
    pub dup_ack_count: u8,
    pub flags: u8,
}

const _: () = assert!(size_of::<DirState>() <= 64);

impl DirState {
    #[inline]
    const fn is_set(&self, bit: u8) -> bool {
        (self.flags & bit) != 0
    }
    #[inline]
    fn set_bit(&mut self, bit: u8, val: bool) {
        if val {
            self.flags |= bit;
        } else {
            self.flags &= !bit;
        }
    }
}

const HOT_HAS_IRTT: u16 = 1 << 0;
const HOT_HANDSHAKE_RETX: u16 = 1 << 1;
const HOT_REFERENCED: u16 = 1 << 2;
const HOT_SAW_FIN: u16 = 1 << 3;
const HOT_SYN_DIR1: u16 = 1 << 4;
const HOT_SYN_ONLY: u16 = 1 << 5;

/// Hot per-flow classification state (`128 B <= 128 B`, 2 cache lines).
#[derive(Debug, Clone, Copy, Default)]
pub struct FlowHot {
    pub dirs: [DirState; 2],
    pub flow_id: u32,
    pub syn_seq: u32,
    pub irtt_us: u32,
    pub hot_flags: u16,
    pub rsts: u16,
}

const _: () = assert!(size_of::<FlowHot>() <= 128);

/// Complete flow metrics persisted at eviction / end-of-capture for `/api/v1/flows`.
#[derive(Debug, Clone, PartialEq)]
pub struct FlowSummary {
    pub flow_id: u32,
    pub key: NormalizedFlowKey,
    pub first_ts_us: u64,
    pub last_ts_us: u64,
    pub syn_ts_us: Option<u64>,
    pub synack_ts_us: Option<u64>,
    pub synack_seq: u32,
    pub packets: [u32; 2],
    pub bytes: [u64; 2],
    pub retx_packets: [u32; 2],
    pub retx_bytes: [u64; 2],
    pub ooo_packets: [u32; 2],
    pub dup_acks: [u32; 2],
    pub rsts: u16,
    pub seen_dirs: u8,
    pub saw_fin: bool,
    pub capture_gap: bool,
    pub handshake_retx: bool,
    pub irtt_us: Option<u32>,
    pub syn_to_synack_us: Option<u32>,
    pub synack_to_ack_us: Option<u32>,
    pub srtt_us: Option<f32>,
    pub rttvar_us: f32,
    pub rtt_max_us: u32,
    pub handshake_completed: bool,
}

impl FlowSummary {
    fn new(flow_id: u32, key: NormalizedFlowKey, ts_us: u64) -> Self {
        Self {
            flow_id,
            key,
            first_ts_us: ts_us,
            last_ts_us: ts_us,
            syn_ts_us: None,
            synack_ts_us: None,
            synack_seq: 0,
            packets: [0; 2],
            bytes: [0; 2],
            retx_packets: [0; 2],
            retx_bytes: [0; 2],
            ooo_packets: [0; 2],
            dup_acks: [0; 2],
            rsts: 0,
            seen_dirs: 0,
            saw_fin: false,
            capture_gap: false,
            handshake_retx: false,
            irtt_us: None,
            syn_to_synack_us: None,
            synack_to_ack_us: None,
            srtt_us: None,
            rttvar_us: 0.0,
            rtt_max_us: 0,
            handshake_completed: false,
        }
    }

    pub fn total_packets(&self) -> u64 {
        u64::from(self.packets[0]) + u64::from(self.packets[1])
    }

    pub fn total_bytes(&self) -> u64 {
        self.bytes[0] + self.bytes[1]
    }

    pub fn total_retx(&self) -> u64 {
        u64::from(self.retx_packets[0]) + u64::from(self.retx_packets[1])
    }

    pub fn total_ooo(&self) -> u64 {
        u64::from(self.ooo_packets[0]) + u64::from(self.ooo_packets[1])
    }

    pub fn total_dupacks(&self) -> u64 {
        u64::from(self.dup_acks[0]) + u64::from(self.dup_acks[1])
    }

    pub fn summary_flags(&self) -> u8 {
        let mut f = 0u8;
        if (self.seen_dirs & 1) != 0 {
            f |= flow_flags::SEEN_DIR0;
        }
        if (self.seen_dirs & 2) != 0 {
            f |= flow_flags::SEEN_DIR1;
        }
        if self.saw_fin {
            f |= flow_flags::SAW_FIN;
        }
        if self.rsts > 0 {
            f |= flow_flags::SAW_RST;
        }
        if self.capture_gap {
            f |= flow_flags::CAPTURE_GAP;
        }
        if self.handshake_retx {
            f |= flow_flags::HANDSHAKE_RETX;
        }
        if self.irtt_us.is_some() {
            f |= flow_flags::HAS_IRTT;
        }
        f
    }

    pub fn rtt_p99_est_us(&self) -> u32 {
        if self.rtt_max_us > 0 {
            self.rtt_max_us
        } else {
            self.irtt_us.unwrap_or(0)
        }
    }

    fn update_rfc6298(&mut self, sample_us: u32) {
        self.rtt_max_us = self.rtt_max_us.max(sample_us);
        let r = sample_us as f32;
        if let Some(prev_srtt) = self.srtt_us {
            let err = (prev_srtt - r).abs();
            self.rttvar_us = 0.75 * self.rttvar_us + 0.25 * err;
            self.srtt_us = Some(0.875 * prev_srtt + 0.125 * r);
        } else {
            self.srtt_us = Some(r);
            self.rttvar_us = r * 0.5;
        }
    }
}

struct Slot {
    hot: FlowHot,
    cold: FlowSummary,
}

/// Bounded HashDoS-resistant flow table with two-tier eviction.
pub struct FlowTable {
    map: HashMap<NormalizedFlowKey, usize, RandomState>,
    slots: Vec<Slot>,
    max_flows: usize,
    next_flow_id: u32,
    evict_hand: usize,
    evictions: u64,
    syn_evictions: u64,
    archived_cap: usize,
    archived: VecDeque<FlowSummary>,
}

impl Default for FlowTable {
    fn default() -> Self {
        Self::new()
    }
}

impl FlowTable {
    pub fn new() -> Self {
        Self::with_limits(MAX_FLOWS_DEFAULT, FLOW_ARCHIVE_CAP_DEFAULT)
    }

    pub fn with_max_flows(max_flows: usize) -> Self {
        Self::with_limits(max_flows, FLOW_ARCHIVE_CAP_DEFAULT)
    }

    pub fn with_limits(max_flows: usize, archived_cap: usize) -> Self {
        let max_flows = max_flows.max(1);
        let initial_cap = max_flows.min(4096);
        Self {
            map: HashMap::with_capacity_and_hasher(initial_cap, RandomState::new()),
            slots: Vec::with_capacity(initial_cap),
            max_flows,
            next_flow_id: 1,
            evict_hand: 0,
            evictions: 0,
            syn_evictions: 0,
            archived_cap,
            archived: VecDeque::new(),
        }
    }

    pub fn active_flows(&self) -> usize {
        self.map.len()
    }

    pub fn max_flows(&self) -> usize {
        self.max_flows
    }

    pub fn evictions(&self) -> u64 {
        self.evictions
    }

    pub fn syn_evictions(&self) -> u64 {
        self.syn_evictions
    }

    pub fn active_slot_by_id(&self, flow_id: u32) -> Option<&FlowSummary> {
        self.slots
            .iter()
            .map(|s| &s.cold)
            .find(|c| c.flow_id == flow_id)
    }

    /// Consumes the table or snapshots all active + bounded archived summaries.
    pub fn snapshot_summaries(&self) -> Vec<FlowSummary> {
        let mut out = Vec::with_capacity(self.archived.len() + self.slots.len());
        out.extend(self.archived.iter().cloned());
        out.extend(self.slots.iter().map(|s| s.cold.clone()));
        out
    }

    /// Drains all archived (evicted/reused) flow summaries accumulated since last drain.
    pub fn drain_archived(&mut self) -> Vec<FlowSummary> {
        self.archived.drain(..).collect()
    }

    /// Returns references/clones of currently active flow summaries (used at end-of-capture flush).
    pub fn drain_active_and_archived(&mut self) -> Vec<FlowSummary> {
        let mut out = self.drain_archived();
        out.extend(self.slots.iter().map(|s| s.cold.clone()));
        out
    }

    fn alloc_flow_id(&mut self) -> u32 {
        let id = self.next_flow_id;
        self.next_flow_id = self.next_flow_id.wrapping_add(1).max(1);
        id
    }

    fn push_archived(&mut self, summary: FlowSummary) {
        if self.archived_cap == 0 {
            return;
        }
        if self.archived.len() >= self.archived_cap {
            self.archived.pop_front();
        }
        self.archived.push_back(summary);
    }

    fn get_or_insert_slot(&mut self, key: NormalizedFlowKey, ts_us: u64) -> usize {
        if let Some(&idx) = self.map.get(&key) {
            return idx;
        }
        if self.slots.len() < self.max_flows {
            let idx = self.slots.len();
            let flow_id = self.alloc_flow_id();
            self.slots.push(Slot {
                hot: FlowHot {
                    flow_id,
                    ..FlowHot::default()
                },
                cold: FlowSummary::new(flow_id, key, ts_us),
            });
            self.map.insert(key, idx);
            return idx;
        }

        // Two-tier eviction:
        // Tier 1: Prefer half-open / SYN-only flows first (scans up to 64 slots from hand).
        let n = self.slots.len();
        let probe_limit = n.min(64);
        let mut chosen: Option<usize> = None;
        for step in 0..probe_limit {
            let idx = (self.evict_hand + step) % n;
            let hot = &self.slots[idx].hot;
            if (hot.hot_flags & HOT_SYN_ONLY) != 0 && (hot.hot_flags & HOT_SAW_FIN) == 0 {
                chosen = Some(idx);
                self.syn_evictions += 1;
                self.evict_hand = (idx + 1) % n;
                break;
            }
        }

        // Tier 2: Second-chance CLOCK sweep.
        let evict_idx = match chosen {
            Some(idx) => idx,
            None => loop {
                let idx = self.evict_hand;
                self.evict_hand = (idx + 1) % n;
                let hot = &mut self.slots[idx].hot;
                if (hot.hot_flags & HOT_REFERENCED) != 0 {
                    hot.hot_flags &= !HOT_REFERENCED;
                } else {
                    if (hot.hot_flags & HOT_SYN_ONLY) != 0 {
                        self.syn_evictions += 1;
                    }
                    break idx;
                }
            },
        };

        self.evictions += 1;
        let new_id = self.alloc_flow_id();
        let old_key = self.slots[evict_idx].cold.key;
        self.map.remove(&old_key);

        let old_summary = std::mem::replace(
            &mut self.slots[evict_idx].cold,
            FlowSummary::new(new_id, key, ts_us),
        );
        self.push_archived(old_summary);
        self.slots[evict_idx].hot = FlowHot {
            flow_id: new_id,
            ..FlowHot::default()
        };
        self.map.insert(key, evict_idx);
        evict_idx
    }

    /// Classifies and accounts one parsed packet.
    pub fn process(&mut self, meta: &PacketMeta, opts: &TcpOpts) -> FlowOutcome {
        let (key, dir) = NormalizedFlowKey::from_meta(meta);
        let idx = self.get_or_insert_slot(key, meta.ts_us);
        let mut out = self.process_inner(idx, dir, key, meta, opts);
        if meta.proto == 6 {
            let slot = &mut self.slots[idx];
            let syn_dir = usize::from((slot.hot.hot_flags & HOT_SYN_DIR1) != 0);
            let is_ack = (meta.tcp_flags & TCP_ACK) != 0;
            let is_rst = (meta.tcp_flags & TCP_RST) != 0;
            if !slot.cold.handshake_completed
                && slot.cold.synack_ts_us.is_some()
                && dir == syn_dir
                && is_ack
                && !is_rst
            {
                slot.cold.handshake_completed = true;
                out.handshake_completed_now = true;
            }
        }
        out
    }

    fn process_inner(
        &mut self,
        idx: usize,
        dir: usize,
        key: NormalizedFlowKey,
        meta: &PacketMeta,
        opts: &TcpOpts,
    ) -> FlowOutcome {
        // Non-TCP protocols track flow counts/bytes only without TCP state tracking.
        if meta.proto != 6 {
            let slot = &mut self.slots[idx];
            slot.hot.hot_flags |= HOT_REFERENCED;
            slot.hot.hot_flags &= !HOT_SYN_ONLY;
            slot.cold.last_ts_us = slot.cold.last_ts_us.max(meta.ts_us);
            slot.cold.seen_dirs |= 1 << dir;
            slot.cold.packets[dir] = slot.cold.packets[dir].saturating_add(1);
            slot.cold.bytes[dir] = slot.cold.bytes[dir].saturating_add(u64::from(meta.wire_len));
            return FlowOutcome {
                flow_id: slot.hot.flow_id,
                dir: dir as u8,
                class: TcpPacketClass::Normal,
                derived_flags: 0,
                rtt_sample_us: None,
                handshake_completed_now: false,
            };
        }

        let is_fin = (meta.tcp_flags & TCP_FIN) != 0;
        let is_syn = (meta.tcp_flags & TCP_SYN) != 0;
        let is_rst = (meta.tcp_flags & TCP_RST) != 0;
        let is_ack = (meta.tcp_flags & TCP_ACK) != 0;

        // Check 5-tuple reuse before mutating counters if a fresh SYN arrives on a closed/idle slot.
        let do_reuse_reset = {
            let slot = &self.slots[idx];
            if is_syn && !is_ack && slot.hot.dirs[dir].is_set(DIR_INIT) {
                let is_syn_retx = meta.seq == slot.hot.syn_seq
                    || meta.seq == slot.hot.dirs[dir].max_seq_end.wrapping_sub(1);
                !is_syn_retx
                    && (slot.hot.rsts > 0
                        || (slot.hot.hot_flags & HOT_SAW_FIN) != 0
                        || meta.ts_us.saturating_sub(slot.cold.last_ts_us) > PORT_REUSE_IDLE_US)
            } else {
                false
            }
        };

        if do_reuse_reset {
            let new_id = self.alloc_flow_id();
            let old_summary = std::mem::replace(
                &mut self.slots[idx].cold,
                FlowSummary::new(new_id, key, meta.ts_us),
            );
            self.push_archived(old_summary);
            self.slots[idx].hot = FlowHot {
                flow_id: new_id,
                ..FlowHot::default()
            };
        }

        let slot = &mut self.slots[idx];
        let hot = &mut slot.hot;
        let cold = &mut slot.cold;
        hot.hot_flags |= HOT_REFERENCED;
        cold.last_ts_us = cold.last_ts_us.max(meta.ts_us);
        cold.seen_dirs |= 1 << dir;
        cold.packets[dir] = cold.packets[dir].saturating_add(1);
        cold.bytes[dir] = cold.bytes[dir].saturating_add(u64::from(meta.wire_len));

        if is_syn && !is_ack && cold.seen_dirs != 0b11 {
            hot.hot_flags |= HOT_SYN_ONLY;
        } else if dir == 1 || cold.seen_dirs == 0b11 || !is_syn {
            hot.hot_flags &= !HOT_SYN_ONLY;
        }

        if is_fin {
            hot.hot_flags |= HOT_SAW_FIN;
            cold.saw_fin = true;
        }
        if is_rst {
            hot.rsts = hot.rsts.saturating_add(1);
            cold.rsts = cold.rsts.saturating_add(1);
        }

        // RST does not consume sequence space (`D04` §C.3).
        let eff_payload = if is_rst { 0 } else { meta.payload_len };
        let seg_len = eff_payload
            .saturating_add(u32::from(is_syn))
            .saturating_add(u32::from(is_fin));
        let seq_end = meta.seq.wrapping_add(seg_len);
        let rev = 1 - dir;

        // 1. Handshake RTT / SYN retransmission handling
        if is_syn && !is_ack {
            if hot.dirs[dir].is_set(DIR_INIT)
                && (meta.seq == hot.syn_seq
                    || meta.seq == hot.dirs[dir].max_seq_end.wrapping_sub(1))
            {
                hot.hot_flags |= HOT_HANDSHAKE_RETX;
                cold.handshake_retx = true;
                hot.dirs[dir].set_bit(DIR_PROBE_TAINTED, true);
                cold.retx_packets[dir] = cold.retx_packets[dir].saturating_add(1);
                cold.retx_bytes[dir] = cold.retx_bytes[dir].saturating_add(u64::from(seg_len));
                return FlowOutcome {
                    flow_id: hot.flow_id,
                    dir: dir as u8,
                    class: TcpPacketClass::Retransmit,
                    derived_flags: derived_flags::RETX,
                    rtt_sample_us: None,
                    handshake_completed_now: false,
                };
            }
            cold.syn_ts_us = Some(meta.ts_us);
            hot.syn_seq = meta.seq;
            if dir == 1 {
                hot.hot_flags |= HOT_SYN_DIR1;
            } else {
                hot.hot_flags &= !HOT_SYN_DIR1;
            }
            hot.dirs[dir].set_bit(DIR_INIT, true);
            hot.dirs[dir].max_seq_end = seq_end;
            hot.dirs[dir].max_seq_ts_us = meta.ts_us;
            maybe_arm_tsval(&mut hot.dirs[dir], meta.ts_us, opts.ts_val);
            return FlowOutcome {
                flow_id: hot.flow_id,
                dir: dir as u8,
                class: TcpPacketClass::Normal,
                derived_flags: 0,
                rtt_sample_us: None,
                handshake_completed_now: false,
            };
        }

        let syn_dir = usize::from((hot.hot_flags & HOT_SYN_DIR1) != 0);
        let mut rtt_sample_us: Option<u32> = None;

        if is_syn && is_ack {
            if hot.dirs[dir].is_set(DIR_INIT) && seq_lt(meta.seq, hot.dirs[dir].max_seq_end) {
                hot.hot_flags |= HOT_HANDSHAKE_RETX;
                cold.handshake_retx = true;
                hot.dirs[dir].set_bit(DIR_PROBE_TAINTED, true);
                cold.retx_packets[dir] = cold.retx_packets[dir].saturating_add(1);
                cold.retx_bytes[dir] = cold.retx_bytes[dir].saturating_add(u64::from(seg_len));
                return FlowOutcome {
                    flow_id: hot.flow_id,
                    dir: dir as u8,
                    class: TcpPacketClass::Retransmit,
                    derived_flags: derived_flags::RETX,
                    rtt_sample_us: None,
                    handshake_completed_now: false,
                };
            }
            if let Some(syn_ts) = cold.syn_ts_us
                && dir != syn_dir
                && (hot.hot_flags & HOT_HANDSHAKE_RETX) == 0
                && meta.ack == hot.syn_seq.wrapping_add(1)
                && cold.synack_ts_us.is_none()
            {
                let d1 = meta.ts_us.saturating_sub(syn_ts).min(u32::MAX as u64) as u32;
                cold.syn_to_synack_us = Some(d1);
                cold.synack_ts_us = Some(meta.ts_us);
                cold.synack_seq = meta.seq;
            }
            hot.dirs[dir].set_bit(DIR_INIT, true);
            if seq_gt(seq_end, hot.dirs[dir].max_seq_end) || hot.dirs[dir].max_seq_end == 0 {
                hot.dirs[dir].max_seq_end = seq_end;
                hot.dirs[dir].max_seq_ts_us = meta.ts_us;
            }
            hot.dirs[dir].last_ack = meta.ack;
            hot.dirs[dir].last_ack_ts_us = meta.ts_us;
            hot.dirs[dir].last_win = meta.window;
            hot.dirs[dir].set_bit(DIR_ACK_INIT, true);
            maybe_arm_tsval(&mut hot.dirs[dir], meta.ts_us, opts.ts_val);
            return FlowOutcome {
                flow_id: hot.flow_id,
                dir: dir as u8,
                class: TcpPacketClass::Normal,
                derived_flags: 0,
                rtt_sample_us: None,
                handshake_completed_now: false,
            };
        }

        // Complete 3-way handshake ACK -> computes iRTT = syn->synack + synack->ack
        if !is_rst
            && is_ack
            && eff_payload == 0
            && !is_fin
            && dir == syn_dir
            && (hot.hot_flags & HOT_HANDSHAKE_RETX) == 0
            && (hot.hot_flags & HOT_HAS_IRTT) == 0
            && let (Some(d1), Some(synack_ts)) = (cold.syn_to_synack_us, cold.synack_ts_us)
            && meta.ack == cold.synack_seq.wrapping_add(1)
        {
            let d2 = meta.ts_us.saturating_sub(synack_ts).min(u32::MAX as u64) as u32;
            let irtt = d1.saturating_add(d2);
            cold.synack_to_ack_us = Some(d2);
            cold.irtt_us = Some(irtt);
            hot.irtt_us = irtt;
            hot.hot_flags |= HOT_HAS_IRTT;
            cold.srtt_us = Some(irtt as f32);
            cold.rttvar_us = (irtt as f32) * 0.5;
            rtt_sample_us = Some(irtt);
        }

        // 2. KeepAlive & ZeroWindowProbe (must precede Retransmit/OOO)
        if !(is_syn || is_fin || is_rst) && hot.dirs[dir].is_set(DIR_INIT) {
            if eff_payload <= 1 && meta.seq == hot.dirs[dir].max_seq_end.wrapping_sub(1) {
                hot.dirs[dir].set_bit(DIR_LAST_KA, true);
                if is_ack {
                    hot.dirs[dir].last_ack = meta.ack;
                    hot.dirs[dir].last_ack_ts_us = meta.ts_us;
                    hot.dirs[dir].last_win = meta.window;
                    hot.dirs[dir].set_bit(DIR_ACK_INIT, true);
                }
                return FlowOutcome {
                    flow_id: hot.flow_id,
                    dir: dir as u8,
                    class: TcpPacketClass::KeepAlive,
                    derived_flags: derived_flags::KEEPALIVE,
                    rtt_sample_us,
                    handshake_completed_now: false,
                };
            }

            if eff_payload == 1
                && meta.seq == hot.dirs[dir].max_seq_end
                && hot.dirs[rev].is_set(DIR_ACK_INIT)
                && hot.dirs[rev].last_win == 0
            {
                if seq_gt(seq_end, hot.dirs[dir].max_seq_end) {
                    hot.dirs[dir].max_seq_end = seq_end;
                    hot.dirs[dir].max_seq_ts_us = meta.ts_us;
                }
                return FlowOutcome {
                    flow_id: hot.flow_id,
                    dir: dir as u8,
                    class: TcpPacketClass::ZeroWindowProbe,
                    derived_flags: 0,
                    rtt_sample_us,
                    handshake_completed_now: false,
                };
            }
        }

        // 3. Pure ACK handling (KeepAliveAck / DupAck / Karn data-ACK RTT)
        if !is_rst && !is_fin && seg_len == 0 && is_ack {
            if !hot.dirs[dir].is_set(DIR_INIT) {
                hot.dirs[dir].set_bit(DIR_INIT, true);
                hot.dirs[dir].max_seq_end = meta.seq;
                hot.dirs[dir].max_seq_ts_us = meta.ts_us;
            }

            let mut gap_flag = 0u8;
            if seq_gt(meta.seq, hot.dirs[dir].max_seq_end) {
                hot.dirs[dir].max_seq_end = meta.seq;
                hot.dirs[dir].max_seq_ts_us = meta.ts_us;
                gap_flag |= derived_flags::CAPTURE_GAP;
                cold.capture_gap = true;
            }

            if hot.dirs[rev].is_set(DIR_LAST_KA)
                && hot.dirs[dir].is_set(DIR_ACK_INIT)
                && meta.ack == hot.dirs[dir].last_ack
                && meta.window == hot.dirs[dir].last_win
            {
                hot.dirs[rev].set_bit(DIR_LAST_KA, false);
                return FlowOutcome {
                    flow_id: hot.flow_id,
                    dir: dir as u8,
                    class: TcpPacketClass::KeepAliveAck,
                    derived_flags: derived_flags::KEEPALIVE | gap_flag,
                    rtt_sample_us,
                    handshake_completed_now: false,
                };
            }

            if hot.dirs[dir].is_set(DIR_ACK_INIT)
                && meta.ack == hot.dirs[dir].last_ack
                && (meta.window == hot.dirs[dir].last_win || opts.has_sack)
            {
                hot.dirs[dir].dup_ack_count = hot.dirs[dir].dup_ack_count.saturating_add(1);
                hot.dirs[dir].last_ack_ts_us = meta.ts_us;
                hot.dirs[dir].last_win = meta.window;
                cold.dup_acks[dir] = cold.dup_acks[dir].saturating_add(1);
                return FlowOutcome {
                    flow_id: hot.flow_id,
                    dir: dir as u8,
                    class: TcpPacketClass::DupAck,
                    derived_flags: derived_flags::DUP_ACK | gap_flag,
                    rtt_sample_us,
                    handshake_completed_now: false,
                };
            }

            // Normal non-duplicate ACK (advance or window update)
            if rtt_sample_us.is_none() {
                rtt_sample_us = sample_rtt_on_ack(hot, cold, dir, meta.ts_us, meta.ack, opts);
            }
            if !hot.dirs[dir].is_set(DIR_ACK_INIT)
                || seq_gt(meta.ack, hot.dirs[dir].last_ack)
                || meta.window != hot.dirs[dir].last_win
            {
                hot.dirs[dir].dup_ack_count = 0;
                hot.dirs[dir].last_ack = meta.ack;
                hot.dirs[dir].last_ack_ts_us = meta.ts_us;
                hot.dirs[dir].last_win = meta.window;
                hot.dirs[dir].set_bit(DIR_ACK_INIT, true);
            }
            maybe_arm_tsval(&mut hot.dirs[dir], meta.ts_us, opts.ts_val);

            return FlowOutcome {
                flow_id: hot.flow_id,
                dir: dir as u8,
                class: TcpPacketClass::Normal,
                derived_flags: gap_flag,
                rtt_sample_us,
                handshake_completed_now: false,
            };
        }

        // 4. Data / FIN / RST segments (clear previous KA indicator unless pure RST)
        if !is_rst {
            hot.dirs[dir].set_bit(DIR_LAST_KA, false);
        }

        if is_ack {
            if rtt_sample_us.is_none() && seg_len > 0 {
                rtt_sample_us = sample_rtt_on_ack(hot, cold, dir, meta.ts_us, meta.ack, opts);
            }
            if !hot.dirs[dir].is_set(DIR_ACK_INIT) || seq_gt(meta.ack, hot.dirs[dir].last_ack) {
                hot.dirs[dir].dup_ack_count = 0;
                hot.dirs[dir].last_ack = meta.ack;
                hot.dirs[dir].last_ack_ts_us = meta.ts_us;
                hot.dirs[dir].last_win = meta.window;
                hot.dirs[dir].set_bit(DIR_ACK_INIT, true);
            }
        }

        if seg_len == 0 {
            return FlowOutcome {
                flow_id: hot.flow_id,
                dir: dir as u8,
                class: TcpPacketClass::Normal,
                derived_flags: 0,
                rtt_sample_us,
                handshake_completed_now: false,
            };
        }

        if !hot.dirs[dir].is_set(DIR_INIT) {
            hot.dirs[dir].set_bit(DIR_INIT, true);
            hot.dirs[dir].max_seq_end = seq_end;
            hot.dirs[dir].max_seq_ts_us = meta.ts_us;
            if eff_payload > 0 {
                arm_data_probe(&mut hot.dirs[dir], seq_end, meta.ts_us);
            }
            maybe_arm_tsval(&mut hot.dirs[dir], meta.ts_us, opts.ts_val);
            return FlowOutcome {
                flow_id: hot.flow_id,
                dir: dir as u8,
                class: TcpPacketClass::Normal,
                derived_flags: 0,
                rtt_sample_us,
                handshake_completed_now: false,
            };
        }

        // Backward sequence cascade
        if seq_lt(meta.seq, hot.dirs[dir].max_seq_end) {
            let backward_dist = hot.dirs[dir].max_seq_end.wrapping_sub(meta.seq);
            if backward_dist > DESYNC_GAP_BYTES {
                hot.dirs[dir].max_seq_end = seq_end;
                hot.dirs[dir].max_seq_ts_us = meta.ts_us;
                hot.dirs[dir].set_bit(DIR_HAS_PROBE, false);
                hot.dirs[dir].set_bit(DIR_PROBE_TAINTED, false);
                cold.capture_gap = true;
                return FlowOutcome {
                    flow_id: hot.flow_id,
                    dir: dir as u8,
                    class: TcpPacketClass::Normal,
                    derived_flags: derived_flags::CAPTURE_GAP,
                    rtt_sample_us,
                    handshake_completed_now: false,
                };
            }

            // Karn's rule: taint active data-ACK probe whenever a retx/OOO overlaps unacked range.
            if hot.dirs[dir].is_set(DIR_HAS_PROBE) {
                hot.dirs[dir].set_bit(DIR_PROBE_TAINTED, true);
            }

            // 4a. Spurious Retransmit
            if !(is_syn || is_fin)
                && eff_payload > 0
                && hot.dirs[rev].is_set(DIR_ACK_INIT)
                && seq_le(seq_end, hot.dirs[rev].last_ack)
            {
                cold.retx_packets[dir] = cold.retx_packets[dir].saturating_add(1);
                cold.retx_bytes[dir] = cold.retx_bytes[dir].saturating_add(u64::from(eff_payload));
                return FlowOutcome {
                    flow_id: hot.flow_id,
                    dir: dir as u8,
                    class: TcpPacketClass::SpuriousRetransmit,
                    derived_flags: derived_flags::SPURIOUS,
                    rtt_sample_us,
                    handshake_completed_now: false,
                };
            }

            // 4b. Fast Retransmit
            if hot.dirs[rev].is_set(DIR_ACK_INIT)
                && hot.dirs[rev].dup_ack_count >= 2
                && meta.seq == hot.dirs[rev].last_ack
                && meta.ts_us.saturating_sub(hot.dirs[rev].last_ack_ts_us) < FAST_RETX_WINDOW_US
            {
                if seq_gt(seq_end, hot.dirs[dir].max_seq_end) {
                    hot.dirs[dir].max_seq_end = seq_end;
                    hot.dirs[dir].max_seq_ts_us = meta.ts_us;
                }
                cold.retx_packets[dir] = cold.retx_packets[dir].saturating_add(1);
                cold.retx_bytes[dir] = cold.retx_bytes[dir].saturating_add(u64::from(eff_payload));
                return FlowOutcome {
                    flow_id: hot.flow_id,
                    dir: dir as u8,
                    class: TcpPacketClass::FastRetransmit,
                    derived_flags: derived_flags::FAST_RETX,
                    rtt_sample_us,
                    handshake_completed_now: false,
                };
            }

            // 4c. Out-of-Order vs 4d. Retransmit (measure delta BEFORE updating max_seq_ts_us!)
            let ooo_delta = meta.ts_us.saturating_sub(hot.dirs[dir].max_seq_ts_us);
            let ooo_thresh = if (hot.hot_flags & HOT_HAS_IRTT) != 0 {
                u64::from(hot.irtt_us.min(OOO_MAX_US))
            } else {
                OOO_FALLBACK_US
            };
            if seq_gt(seq_end, hot.dirs[dir].max_seq_end) {
                hot.dirs[dir].max_seq_end = seq_end;
                hot.dirs[dir].max_seq_ts_us = meta.ts_us;
            }
            if ooo_delta < ooo_thresh {
                cold.ooo_packets[dir] = cold.ooo_packets[dir].saturating_add(1);
                return FlowOutcome {
                    flow_id: hot.flow_id,
                    dir: dir as u8,
                    class: TcpPacketClass::OutOfOrder,
                    derived_flags: derived_flags::OOO,
                    rtt_sample_us,
                    handshake_completed_now: false,
                };
            }

            cold.retx_packets[dir] = cold.retx_packets[dir].saturating_add(1);
            cold.retx_bytes[dir] = cold.retx_bytes[dir].saturating_add(u64::from(eff_payload));
            return FlowOutcome {
                flow_id: hot.flow_id,
                dir: dir as u8,
                class: TcpPacketClass::Retransmit,
                derived_flags: derived_flags::RETX,
                rtt_sample_us,
                handshake_completed_now: false,
            };
        }

        // Forward progression (`seq >= max_seq_end`)
        let mut gap_flag = 0u8;
        if seq_gt(meta.seq, hot.dirs[dir].max_seq_end) {
            gap_flag = derived_flags::CAPTURE_GAP;
            cold.capture_gap = true;
        }
        hot.dirs[dir].max_seq_end = seq_end;
        hot.dirs[dir].max_seq_ts_us = meta.ts_us;

        if eff_payload > 0
            && (!hot.dirs[dir].is_set(DIR_HAS_PROBE)
                || meta.ts_us.saturating_sub(hot.dirs[dir].rtt_probe_ts_us) > PROBE_EXPIRE_US)
        {
            arm_data_probe(&mut hot.dirs[dir], seq_end, meta.ts_us);
        }
        maybe_arm_tsval(&mut hot.dirs[dir], meta.ts_us, opts.ts_val);

        FlowOutcome {
            flow_id: hot.flow_id,
            dir: dir as u8,
            class: TcpPacketClass::Normal,
            derived_flags: gap_flag,
            rtt_sample_us,
            handshake_completed_now: false,
        }
    }
}

#[inline]
fn arm_data_probe(d: &mut DirState, seq_end: u32, ts_us: u64) {
    d.rtt_probe_seq_end = seq_end;
    d.rtt_probe_ts_us = ts_us;
    d.set_bit(DIR_HAS_PROBE, true);
    d.set_bit(DIR_PROBE_TAINTED, false);
}

#[inline]
fn maybe_arm_tsval(d: &mut DirState, ts_us: u64, ts_val: Option<u32>) {
    let Some(v) = ts_val else {
        return;
    };
    let expired =
        d.is_set(DIR_HAS_TSVAL) && ts_us.saturating_sub(d.last_tsval_ts_us) > PROBE_EXPIRE_US;
    let strictly_advances = !d.is_set(DIR_HAS_TSVAL) || seq_gt(v, d.last_tsval);
    if strictly_advances && (!d.is_set(DIR_HAS_TSVAL) || expired) {
        d.last_tsval = v;
        d.last_tsval_ts_us = ts_us;
        d.set_bit(DIR_HAS_TSVAL, true);
    }
}

fn sample_rtt_on_ack(
    hot: &mut FlowHot,
    cold: &mut FlowSummary,
    dir: usize,
    ts_us: u64,
    ack: u32,
    opts: &TcpOpts,
) -> Option<u32> {
    let rev = 1 - dir;
    let mut sample: Option<u32> = None;

    // Single-slot Karn-safe data-ACK probe
    if hot.dirs[rev].is_set(DIR_HAS_PROBE) {
        let age = ts_us.saturating_sub(hot.dirs[rev].rtt_probe_ts_us);
        if age > PROBE_EXPIRE_US {
            hot.dirs[rev].set_bit(DIR_HAS_PROBE, false);
            hot.dirs[rev].set_bit(DIR_PROBE_TAINTED, false);
        } else if seq_le(hot.dirs[rev].rtt_probe_seq_end, ack) {
            if !hot.dirs[rev].is_set(DIR_PROBE_TAINTED) && ts_us >= hot.dirs[rev].rtt_probe_ts_us {
                let r = age.min(u32::MAX as u64) as u32;
                cold.update_rfc6298(r);
                sample = Some(r);
            }
            hot.dirs[rev].set_bit(DIR_HAS_PROBE, false);
            hot.dirs[rev].set_bit(DIR_PROBE_TAINTED, false);
        }
    }

    // Optional TSval/TSecr fallback if data probe did not yield a sample
    if sample.is_none()
        && hot.dirs[rev].is_set(DIR_HAS_TSVAL)
        && let Some(ecr) = opts.ts_ecr
    {
        let age = ts_us.saturating_sub(hot.dirs[rev].last_tsval_ts_us);
        if age > PROBE_EXPIRE_US {
            hot.dirs[rev].set_bit(DIR_HAS_TSVAL, false);
        } else if ecr == hot.dirs[rev].last_tsval && ts_us >= hot.dirs[rev].last_tsval_ts_us {
            let r = age.min(u32::MAX as u64) as u32;
            cold.update_rfc6298(r);
            hot.dirs[rev].set_bit(DIR_HAS_TSVAL, false);
            sample = Some(r);
        }
    }

    sample
}
