//! Streaming binary `.nflw` persistence and indexed top-N querying for [`FlowSummary`] records.

use crate::filter::FilterAst;
use crate::flow::{FlowSummary, NormalizedFlowKey, flow_flags};
use crate::store::StoreError;
use std::collections::{BinaryHeap, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

const NFLW_MAGIC: [u8; 4] = *b"NFLW";
const NFLW_VERSION: u16 = 1;
const NFLW_HEADER_LEN: usize = 24;
const FLOW_RECORD_LEN: usize = 112;
const NFLW_TRAILER_LEN: usize = 8;
const MAX_FLOW_RECORDS_READ: u64 = 4_000_000;
const MAX_NFLW_FILE_BYTES: u64 = 512 * 1024 * 1024;

const FLAG_HAS_SRTT: u8 = 1 << 7;

/// Sort keys supported by `GET /api/v1/flows`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowSort {
    Bytes,
    Packets,
    Retx,
    RttP99,
}

impl FlowSort {
    pub fn parse(raw: Option<&str>) -> Result<Self, &'static str> {
        match raw.unwrap_or("bytes") {
            "bytes" => Ok(Self::Bytes),
            "packets" => Ok(Self::Packets),
            "retx" => Ok(Self::Retx),
            "rtt_p99" => Ok(Self::RttP99),
            _ => Err("sort must be one of bytes|packets|retx|rtt_p99"),
        }
    }

    #[inline]
    fn primary_score(self, f: &FlowSummary) -> u64 {
        match self {
            Self::Bytes => f.total_bytes(),
            Self::Packets => f.total_packets(),
            Self::Retx => f.total_retx(),
            Self::RttP99 => u64::from(f.rtt_p99_est_us()),
        }
    }
}

/// Streams fixed-size 112 B `FlowSummary` records to `<segment>.nflw` with incremental CRC32C.
pub struct FlowSegmentWriter {
    file: File,
    count: u64,
    body_crc: u32,
    finished: bool,
}

impl FlowSegmentWriter {
    pub fn create(path: &Path) -> Result<Self, StoreError> {
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(path)?;
        file.write_all(&[0u8; NFLW_HEADER_LEN])?;
        Ok(Self {
            file,
            count: 0,
            body_crc: 0,
            finished: false,
        })
    }

    pub fn write_batch(&mut self, flows: &[FlowSummary]) -> Result<(), StoreError> {
        if flows.is_empty() {
            return Ok(());
        }
        let mut buf = Vec::with_capacity(flows.len() * FLOW_RECORD_LEN);
        for f in flows {
            buf.extend_from_slice(&encode_flow_record(f));
        }
        self.body_crc = crc32c::crc32c_append(self.body_crc, &buf);
        self.file.write_all(&buf)?;
        self.count = self.count.saturating_add(flows.len() as u64);
        Ok(())
    }

    pub fn finish(&mut self) -> Result<u64, StoreError> {
        if self.finished {
            return Ok(self.count);
        }
        let mut header = [0u8; NFLW_HEADER_LEN];
        header[0..4].copy_from_slice(&NFLW_MAGIC);
        header[4..6].copy_from_slice(&NFLW_VERSION.to_le_bytes());
        header[8..16].copy_from_slice(&self.count.to_le_bytes());
        let header_crc = crc32c::crc32c(&header);

        let mut trailer = [0u8; NFLW_TRAILER_LEN];
        trailer[0..4].copy_from_slice(&self.body_crc.to_le_bytes());
        trailer[4..8].copy_from_slice(&header_crc.to_le_bytes());
        self.file.write_all(&trailer)?;
        self.file.seek(SeekFrom::Start(0))?;
        self.file.write_all(&header)?;
        self.file.sync_data()?;
        self.finished = true;
        Ok(self.count)
    }
}

/// Reads and verifies both header and body CRC32C checksums of a `.nflw` file.
pub fn read_nflw(path: &Path) -> Result<Vec<FlowSummary>, StoreError> {
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    if file_len < (NFLW_HEADER_LEN + NFLW_TRAILER_LEN) as u64 {
        return Err(StoreError::Truncated(
            "nflw file shorter than header + trailer",
        ));
    }
    if file_len > MAX_NFLW_FILE_BYTES {
        return Err(StoreError::CorruptLayout("nflw file exceeds 512 MiB cap"));
    }
    let mut raw = vec![0u8; file_len as usize];
    file.read_exact(&mut raw)?;
    decode_nflw_bytes(&raw)
}

/// Validates and decodes an in-memory `.nflw` byte buffer without trusting unvalidated lengths.
pub fn decode_nflw_bytes(raw: &[u8]) -> Result<Vec<FlowSummary>, StoreError> {
    if raw.len() < NFLW_HEADER_LEN + NFLW_TRAILER_LEN {
        return Err(StoreError::Truncated(
            "nflw buffer shorter than header + trailer",
        ));
    }
    if (raw.len() as u64) > MAX_NFLW_FILE_BYTES {
        return Err(StoreError::CorruptLayout("nflw buffer exceeds 512 MiB cap"));
    }

    let header = &raw[0..NFLW_HEADER_LEN];
    if header[0..4] != NFLW_MAGIC {
        return Err(StoreError::InvalidFileMagic(
            header[0..4].try_into().unwrap_or([0; 4]),
        ));
    }
    let version = u16::from_le_bytes(header[4..6].try_into().unwrap_or([0; 2]));
    if version != NFLW_VERSION {
        return Err(StoreError::UnsupportedVersion(version));
    }
    let count = u64::from_le_bytes(header[8..16].try_into().unwrap_or([0; 8]));
    if count > MAX_FLOW_RECORDS_READ {
        return Err(StoreError::CorruptLayout("nflw record count exceeds guard"));
    }
    let expected_body_len = count
        .checked_mul(FLOW_RECORD_LEN as u64)
        .ok_or(StoreError::CorruptLayout("nflw body size overflow"))?;
    let expected_total = (NFLW_HEADER_LEN as u64)
        .checked_add(expected_body_len)
        .and_then(|v| v.checked_add(NFLW_TRAILER_LEN as u64))
        .ok_or(StoreError::CorruptLayout("nflw total size overflow"))?;
    if expected_total != raw.len() as u64 {
        return Err(StoreError::Truncated("nflw buffer size mismatch"));
    }

    let body_end = NFLW_HEADER_LEN + (expected_body_len as usize);
    let body = &raw[NFLW_HEADER_LEN..body_end];
    let trailer = &raw[body_end..];

    let expected_body_crc = u32::from_le_bytes(trailer[0..4].try_into().unwrap_or([0; 4]));
    let expected_hdr_crc = u32::from_le_bytes(trailer[4..8].try_into().unwrap_or([0; 4]));
    if crc32c::crc32c(header) != expected_hdr_crc {
        return Err(StoreError::CorruptLayout("nflw header crc mismatch"));
    }
    if crc32c::crc32c(body) != expected_body_crc {
        return Err(StoreError::CorruptLayout("nflw body crc mismatch"));
    }

    let mut out = Vec::with_capacity(count as usize);
    for chunk in body.chunks_exact(FLOW_RECORD_LEN) {
        let arr: &[u8; FLOW_RECORD_LEN] = chunk
            .try_into()
            .map_err(|_| StoreError::Truncated("flow record chunk"))?;
        out.push(decode_flow_record(arr));
    }
    Ok(out)
}

/// Time-indexed flow summary table avoiding full-vector copies and full sorts on `/api/v1/flows`.
#[derive(Debug, Clone, Default)]
pub struct FlowIndex {
    flows: Vec<FlowSummary>,
    max_last_ts_prefix: Vec<u64>,
    by_id: HashMap<u32, usize>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct HeapCandidate {
    primary: u64,
    bytes: u64,
    flow_id: u32,
    idx: usize,
}

// Ordered so BinaryHeap pops the *worst* among the kept top-N (smallest primary, smallest bytes, largest flow_id).
impl Ord for HeapCandidate {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        other
            .primary
            .cmp(&self.primary)
            .then_with(|| other.bytes.cmp(&self.bytes))
            .then_with(|| self.flow_id.cmp(&other.flow_id))
    }
}

impl PartialOrd for HeapCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl FlowIndex {
    /// Builds an interval-prunable index (`first_ts_us` sorted + `max_last_ts_prefix` + `flow_id` map).
    pub fn build(mut flows: Vec<FlowSummary>) -> Self {
        flows.sort_unstable_by(|a, b| {
            a.first_ts_us
                .cmp(&b.first_ts_us)
                .then_with(|| a.flow_id.cmp(&b.flow_id))
        });
        let mut max_last_ts_prefix = Vec::with_capacity(flows.len());
        let mut by_id = HashMap::with_capacity(flows.len());
        let mut max_last = 0u64;
        for (idx, f) in flows.iter().enumerate() {
            max_last = max_last.max(f.last_ts_us);
            max_last_ts_prefix.push(max_last);
            by_id.insert(f.flow_id, idx);
        }
        Self {
            flows,
            max_last_ts_prefix,
            by_id,
        }
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    pub fn flows(&self) -> &[FlowSummary] {
        &self.flows
    }

    pub fn get_by_id(&self, flow_id: u32) -> Option<&FlowSummary> {
        self.by_id.get(&flow_id).map(|&idx| &self.flows[idx])
    }

    /// Queries top-N flows overlapping `[from, to]` via binary search + `max_last_ts_prefix` early break
    /// and a bounded heap of size `<= top` (clones only the final winners).
    pub fn query_top(
        &self,
        from: u64,
        to: u64,
        filter: &FilterAst,
        sort: FlowSort,
        top: usize,
    ) -> Vec<FlowSummary> {
        if top == 0 || from > to || self.flows.is_empty() {
            return Vec::new();
        }
        let hi = self.flows.partition_point(|f| f.first_ts_us <= to);
        let mut heap: BinaryHeap<HeapCandidate> = BinaryHeap::with_capacity(top + 1);
        let has_filter = !filter.is_empty();

        let mut i = hi;
        while i > 0 {
            i -= 1;
            if self.max_last_ts_prefix[i] < from {
                break;
            }
            let f = &self.flows[i];
            if f.last_ts_us < from {
                continue;
            }
            if has_filter && !filter.matches_flow(f) {
                continue;
            }
            let cand = HeapCandidate {
                primary: sort.primary_score(f),
                bytes: f.total_bytes(),
                flow_id: f.flow_id,
                idx: i,
            };
            if heap.len() < top {
                heap.push(cand);
            } else if let Some(worst) = heap.peek()
                && cand < *worst
            {
                // `cand < worst` under our Ord means `cand` has a *strictly better* rank than `worst`.
                heap.pop();
                heap.push(cand);
            }
        }

        let mut winners = heap.into_vec();
        winners.sort_unstable();
        winners
            .into_iter()
            .map(|c| self.flows[c.idx].clone())
            .collect()
    }
}

/// Filters flows overlapping `[from, to]`, matches `filter`, sorts descending, and returns up to `top`.
pub fn query_top_flows(
    flows: &[FlowSummary],
    from: u64,
    to: u64,
    filter: &FilterAst,
    sort: FlowSort,
    top: usize,
) -> Vec<FlowSummary> {
    if top == 0 || from > to {
        return Vec::new();
    }
    let mut heap: BinaryHeap<HeapCandidate> = BinaryHeap::with_capacity(top + 1);
    let has_filter = !filter.is_empty();

    for (idx, f) in flows.iter().enumerate() {
        if f.last_ts_us < from || f.first_ts_us > to {
            continue;
        }
        if has_filter && !filter.matches_flow(f) {
            continue;
        }
        let cand = HeapCandidate {
            primary: sort.primary_score(f),
            bytes: f.total_bytes(),
            flow_id: f.flow_id,
            idx,
        };
        if heap.len() < top {
            heap.push(cand);
        } else if let Some(worst) = heap.peek()
            && cand < *worst
        {
            heap.pop();
            heap.push(cand);
        }
    }

    let mut winners = heap.into_vec();
    winners.sort_unstable();
    winners.into_iter().map(|c| flows[c.idx].clone()).collect()
}

fn encode_flow_record(f: &FlowSummary) -> [u8; FLOW_RECORD_LEN] {
    let mut b = [0u8; FLOW_RECORD_LEN];
    let mut flags = f.summary_flags();
    if f.srtt_us.is_some() {
        flags |= FLAG_HAS_SRTT;
    }
    b[0..4].copy_from_slice(&f.flow_id.to_le_bytes());
    b[4..8].copy_from_slice(&f.key.addr_lo.to_le_bytes());
    b[8..12].copy_from_slice(&f.key.addr_hi.to_le_bytes());
    b[12..14].copy_from_slice(&f.key.port_lo.to_le_bytes());
    b[14..16].copy_from_slice(&f.key.port_hi.to_le_bytes());
    b[16] = f.key.proto;
    b[17] = flags;
    b[18..20].copy_from_slice(&f.rsts.to_le_bytes());
    b[20..28].copy_from_slice(&f.first_ts_us.to_le_bytes());
    b[28..36].copy_from_slice(&f.last_ts_us.to_le_bytes());
    b[36..40].copy_from_slice(&f.packets[0].to_le_bytes());
    b[40..44].copy_from_slice(&f.packets[1].to_le_bytes());
    b[44..52].copy_from_slice(&f.bytes[0].to_le_bytes());
    b[52..60].copy_from_slice(&f.bytes[1].to_le_bytes());
    b[60..64].copy_from_slice(&f.retx_packets[0].to_le_bytes());
    b[64..68].copy_from_slice(&f.retx_packets[1].to_le_bytes());
    b[68..76].copy_from_slice(&f.retx_bytes[0].to_le_bytes());
    b[76..84].copy_from_slice(&f.retx_bytes[1].to_le_bytes());
    b[84..88].copy_from_slice(&f.ooo_packets[0].to_le_bytes());
    b[88..92].copy_from_slice(&f.ooo_packets[1].to_le_bytes());
    b[92..96].copy_from_slice(&f.dup_acks[0].to_le_bytes());
    b[96..100].copy_from_slice(&f.dup_acks[1].to_le_bytes());
    b[100..104].copy_from_slice(&f.irtt_us.unwrap_or(u32::MAX).to_le_bytes());
    b[104..108].copy_from_slice(&f.srtt_us.unwrap_or(0.0).to_bits().to_le_bytes());
    b[108..112].copy_from_slice(&f.rtt_max_us.to_le_bytes());
    b
}

fn decode_flow_record(b: &[u8; FLOW_RECORD_LEN]) -> FlowSummary {
    let u64_at = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap_or([0; 8]));
    let u32_at = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap_or([0; 4]));
    let u16_at = |o: usize| u16::from_le_bytes(b[o..o + 2].try_into().unwrap_or([0; 2]));

    let flags = b[17];
    let irtt_raw = u32_at(100);
    let srtt_bits = u32_at(104);
    let seen_dirs = (flags & flow_flags::SEEN_DIR0) | (flags & flow_flags::SEEN_DIR1);

    FlowSummary {
        flow_id: u32_at(0),
        key: NormalizedFlowKey {
            addr_lo: u32_at(4),
            addr_hi: u32_at(8),
            port_lo: u16_at(12),
            port_hi: u16_at(14),
            proto: b[16],
        },
        first_ts_us: u64_at(20),
        last_ts_us: u64_at(28),
        syn_ts_us: None,
        synack_ts_us: None,
        synack_seq: 0,
        packets: [u32_at(36), u32_at(40)],
        bytes: [u64_at(44), u64_at(52)],
        retx_packets: [u32_at(60), u32_at(64)],
        retx_bytes: [u64_at(68), u64_at(76)],
        ooo_packets: [u32_at(84), u32_at(88)],
        dup_acks: [u32_at(92), u32_at(96)],
        rsts: u16_at(18),
        seen_dirs,
        saw_fin: (flags & flow_flags::SAW_FIN) != 0,
        handshake_completed: (flags & flow_flags::HAS_IRTT) != 0,
        capture_gap: (flags & flow_flags::CAPTURE_GAP) != 0,
        handshake_retx: (flags & flow_flags::HANDSHAKE_RETX) != 0,
        irtt_us: if irtt_raw == u32::MAX && (flags & flow_flags::HAS_IRTT) == 0 {
            None
        } else {
            Some(irtt_raw)
        },
        syn_to_synack_us: None,
        synack_to_ack_us: None,
        srtt_us: if (flags & FLAG_HAS_SRTT) != 0 {
            Some(f32::from_bits(srtt_bits))
        } else {
            None
        },
        rttvar_us: 0.0,
        rtt_max_us: u32_at(108),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn nflw_roundtrips_and_rejects_corruption() {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("nc_nflw_{}_{id}.nflw", std::process::id()));

        let f1 = FlowSummary {
            flow_id: 7,
            key: NormalizedFlowKey {
                addr_lo: 0xC6336401,
                addr_hi: 0xCB007102,
                port_lo: 51000,
                port_hi: 443,
                proto: 6,
            },
            first_ts_us: 1_000_000,
            last_ts_us: 5_000_000,
            syn_ts_us: None,
            synack_ts_us: None,
            synack_seq: 0,
            packets: [12, 10],
            bytes: [1400, 8200],
            retx_packets: [2, 0],
            retx_bytes: [240, 0],
            ooo_packets: [1, 0],
            dup_acks: [0, 3],
            rsts: 1,
            seen_dirs: 3,
            saw_fin: true,
            handshake_completed: true,
            capture_gap: false,
            handshake_retx: false,
            irtt_us: Some(4_200),
            syn_to_synack_us: None,
            synack_to_ack_us: None,
            srtt_us: Some(4_150.5),
            rttvar_us: 120.0,
            rtt_max_us: 8_900,
        };

        let mut writer = FlowSegmentWriter::create(&path).expect("create nflw");
        writer
            .write_batch(std::slice::from_ref(&f1))
            .expect("write batch");
        assert_eq!(writer.finish().expect("finish"), 1);

        let loaded = read_nflw(&path).expect("read nflw");
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].flow_id, f1.flow_id);
        assert_eq!(loaded[0].key, f1.key);
        assert_eq!(loaded[0].packets, f1.packets);
        assert_eq!(loaded[0].bytes, f1.bytes);
        assert_eq!(loaded[0].retx_packets, f1.retx_packets);
        assert_eq!(loaded[0].ooo_packets, f1.ooo_packets);
        assert_eq!(loaded[0].dup_acks, f1.dup_acks);
        assert_eq!(loaded[0].irtt_us, f1.irtt_us);
        assert_eq!(loaded[0].srtt_us, f1.srtt_us);
        assert_eq!(loaded[0].rtt_max_us, f1.rtt_max_us);
        assert!(loaded[0].saw_fin);

        let mut bytes = std::fs::read(&path).expect("read raw");
        bytes[40] ^= 0x01;
        std::fs::write(&path, &bytes).expect("corrupt");
        assert!(read_nflw(&path).is_err());

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn flow_index_500k_top_query_matches_linear_and_prunes() {
        let mut flows = Vec::with_capacity(500_000);
        for i in 0..500_000u32 {
            let t0 = u64::from(i) * 100;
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
        let idx = FlowIndex::build(flows.clone());
        let win_from = 25_000_000u64;
        let win_to = 25_500_000u64;
        let got = idx.query_top(win_from, win_to, &FilterAst::empty(), FlowSort::Bytes, 50);
        let expected = query_top_flows(
            &flows,
            win_from,
            win_to,
            &FilterAst::empty(),
            FlowSort::Bytes,
            50,
        );
        assert_eq!(got.len(), 50);
        let got_ids: Vec<u32> = got.iter().map(|f| f.flow_id).collect();
        let exp_ids: Vec<u32> = expected.iter().map(|f| f.flow_id).collect();
        assert_eq!(got_ids, exp_ids);
        assert_eq!(idx.get_by_id(123_456).unwrap().flow_id, 123_456);
    }
}
