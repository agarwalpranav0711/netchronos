//! Streaming binary `.nflw` persistence for evicted and active [`FlowSummary`] records.

use crate::filter::FilterAst;
use crate::flow::{FlowSummary, NormalizedFlowKey, flow_flags};
use crate::store::StoreError;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

const NFLW_MAGIC: [u8; 4] = *b"NFLW";
const NFLW_VERSION: u16 = 1;
const NFLW_HEADER_LEN: usize = 24;
const FLOW_RECORD_LEN: usize = 112;
const NFLW_TRAILER_LEN: usize = 8;
const MAX_FLOW_RECORDS_READ: u64 = 20_000_000;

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

    let mut header = [0u8; NFLW_HEADER_LEN];
    file.read_exact(&mut header)?;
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
    if (NFLW_HEADER_LEN as u64) + expected_body_len + (NFLW_TRAILER_LEN as u64) != file_len {
        return Err(StoreError::Truncated("nflw file size mismatch"));
    }

    let mut body = vec![0u8; expected_body_len as usize];
    file.read_exact(&mut body)?;
    let mut trailer = [0u8; NFLW_TRAILER_LEN];
    file.read_exact(&mut trailer)?;

    let expected_body_crc = u32::from_le_bytes(trailer[0..4].try_into().unwrap_or([0; 4]));
    let expected_hdr_crc = u32::from_le_bytes(trailer[4..8].try_into().unwrap_or([0; 4]));
    if crc32c::crc32c(&header) != expected_hdr_crc {
        return Err(StoreError::CorruptLayout("nflw header crc mismatch"));
    }
    if crc32c::crc32c(&body) != expected_body_crc {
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

/// Filters flows overlapping `[from, to]`, matches `filter`, sorts descending, and returns up to `top`.
pub fn query_top_flows(
    flows: &[FlowSummary],
    from: u64,
    to: u64,
    filter: &FilterAst,
    sort: FlowSort,
    top: usize,
) -> Vec<FlowSummary> {
    let mut matches: Vec<FlowSummary> = flows
        .iter()
        .filter(|f| f.last_ts_us >= from && f.first_ts_us <= to && filter.matches_flow(f))
        .cloned()
        .collect();

    matches.sort_unstable_by(|a, b| {
        let ord = match sort {
            FlowSort::Bytes => b.total_bytes().cmp(&a.total_bytes()),
            FlowSort::Packets => b.total_packets().cmp(&a.total_packets()),
            FlowSort::Retx => b
                .total_retx()
                .cmp(&a.total_retx())
                .then_with(|| b.total_bytes().cmp(&a.total_bytes())),
            FlowSort::RttP99 => b
                .rtt_p99_est_us()
                .cmp(&a.rtt_p99_est_us())
                .then_with(|| b.total_bytes().cmp(&a.total_bytes())),
        };
        ord.then_with(|| a.flow_id.cmp(&b.flow_id))
    });
    matches.truncate(top);
    matches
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
}
