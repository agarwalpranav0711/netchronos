//! Positional `.nchr` v1 reader with 128 MiB column LRU cache, skew-safe index, late materialization, and crash recovery.

use crate::filter::{FilterAst, FilterClause, ip_matches};
use crate::store::codec::{decode_ts_u64, decode_u8, decode_u16, decode_u32, decompress_if_needed};
use crate::store::format::{
    BLOCK_PREAMBLE_LEN, BlockIndexEntry, BlockPreamble, COL_DIR_ENTRY_LEN, ColId, ColumnDirEntry,
    FILE_HEADER_LEN, FOOTER_ENTRY_LEN, FOOTER_HEADER_LEN, FOOTER_MAGIC, FOOTER_TAIL_LEN,
    FileHeader, MAX_BLOCK_ROWS, StoreError, TRAILER_LEN, TRAILER_MAGIC, align8, align8_u64,
};
use nc_parse::PacketMeta;
use std::collections::{HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::Path;
use std::sync::{Arc, Mutex};

pub const DEFAULT_CACHE_CAPACITY_BYTES: usize = 128 * 1024 * 1024;

/// Decoded typed column vector cached in the 128 MiB userspace LRU.
#[derive(Debug, Clone)]
pub enum DecodedCol {
    U64(Vec<u64>),
    U32(Vec<u32>),
    U16(Vec<u16>),
    U8(Vec<u8>),
}

impl DecodedCol {
    pub fn byte_size(&self) -> usize {
        match self {
            Self::U64(v) => v.len() * 8,
            Self::U32(v) => v.len() * 4,
            Self::U16(v) => v.len() * 2,
            Self::U8(v) => v.len(),
        }
    }

    fn as_u64(&self) -> Result<&[u64], StoreError> {
        match self {
            Self::U64(v) => Ok(v),
            _ => Err(StoreError::CorruptLayout("column type mismatch (u64)")),
        }
    }

    fn as_u32(&self) -> Result<&[u32], StoreError> {
        match self {
            Self::U32(v) => Ok(v),
            _ => Err(StoreError::CorruptLayout("column type mismatch (u32)")),
        }
    }

    fn as_u16(&self) -> Result<&[u16], StoreError> {
        match self {
            Self::U16(v) => Ok(v),
            _ => Err(StoreError::CorruptLayout("column type mismatch (u16)")),
        }
    }

    fn as_u8(&self) -> Result<&[u8], StoreError> {
        match self {
            Self::U8(v) => Ok(v),
            _ => Err(StoreError::CorruptLayout("column type mismatch (u8)")),
        }
    }
}

/// Thread-safe byte-bounded LRU cache for decoded column chunks (`128 MiB` default).
pub struct LruColumnCache {
    capacity_bytes: usize,
    used_bytes: usize,
    map: HashMap<(u64, usize, u16), Arc<DecodedCol>>,
    order: VecDeque<(u64, usize, u16)>,
}

impl LruColumnCache {
    pub fn new(capacity_bytes: usize) -> Self {
        Self {
            capacity_bytes: capacity_bytes.max(1024),
            used_bytes: 0,
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    pub fn used_bytes(&self) -> usize {
        self.used_bytes
    }

    pub fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
        self.used_bytes = 0;
    }

    pub fn get(&mut self, key: (u64, usize, u16)) -> Option<Arc<DecodedCol>> {
        let val = self.map.get(&key).cloned()?;
        self.touch(key);
        Some(val)
    }

    pub fn insert(&mut self, key: (u64, usize, u16), col: Arc<DecodedCol>) {
        let sz = col.byte_size();
        if sz > self.capacity_bytes {
            return;
        }
        if let Some(prev) = self.map.remove(&key) {
            self.used_bytes = self.used_bytes.saturating_sub(prev.byte_size());
            self.order.retain(|&k| k != key);
        }
        while self.used_bytes + sz > self.capacity_bytes {
            let Some(evict_key) = self.order.pop_front() else {
                break;
            };
            if let Some(evicted) = self.map.remove(&evict_key) {
                self.used_bytes = self.used_bytes.saturating_sub(evicted.byte_size());
            }
        }
        self.used_bytes += sz;
        self.map.insert(key, col);
        self.order.push_back(key);
    }

    fn touch(&mut self, key: (u64, usize, u16)) {
        if let Some(pos) = self.order.iter().position(|&k| k == key) {
            self.order.remove(pos);
            self.order.push_back(key);
        }
    }
}

/// Filter predicates pushed down into `.nchr` v1 block-summary and row-bitmask evaluation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueryFilter {
    /// Exact IPv4 match on `(src_ip == ip || dst_ip == ip)` with prefix length `0..=32`.
    pub ip_either: Option<(u32, u8)>,
    pub src_ip: Option<(u32, u8)>,
    pub dst_ip: Option<(u32, u8)>,
    /// Inclusive port range `(lo, hi)` matched on `(src_port || dst_port)`.
    pub port_either: Option<(u16, u16)>,
    pub src_port: Option<(u16, u16)>,
    pub dst_port: Option<(u16, u16)>,
    pub proto: Option<u8>,
    /// Required TCP flags (`(row_tcp_flags & mask) == mask`).
    pub tcp_flags_all: u8,
    /// Required derived behavioral flags (`(row_derived & mask) != 0` when `derived_any_mask != 0`).
    pub derived_any_mask: u8,
    pub flow_id: Option<u32>,
}

impl QueryFilter {
    #[inline]
    fn ip_matches(ip: u32, net: u32, prefix: u8) -> bool {
        if prefix == 0 {
            return true;
        }
        let mask = if prefix >= 32 {
            u32::MAX
        } else {
            u32::MAX << (32 - prefix)
        };
        (ip & mask) == (net & mask)
    }

    pub fn block_might_match(&self, entry: &BlockIndexEntry) -> bool {
        if let Some(p) = self.proto {
            let bit = match p {
                6 => 1 << 0,
                17 => 1 << 1,
                _ => 1 << 2,
            };
            if (entry.proto_summary & bit) == 0 {
                return false;
            }
        }
        if self.tcp_flags_all != 0
            && (entry.tcp_flag_summary & u16::from(self.tcp_flags_all))
                != u16::from(self.tcp_flags_all)
        {
            return false;
        }
        if self.derived_any_mask != 0 && (entry.derived_summary & self.derived_any_mask) == 0 {
            return false;
        }
        true
    }

    pub fn matches_row(&self, meta: &PacketMeta, flow_id: u32, derived_flags: u8) -> bool {
        if let Some((net, pfx)) = self.ip_either
            && !Self::ip_matches(meta.src_ip, net, pfx)
            && !Self::ip_matches(meta.dst_ip, net, pfx)
        {
            return false;
        }
        if let Some((net, pfx)) = self.src_ip
            && !Self::ip_matches(meta.src_ip, net, pfx)
        {
            return false;
        }
        if let Some((net, pfx)) = self.dst_ip
            && !Self::ip_matches(meta.dst_ip, net, pfx)
        {
            return false;
        }
        if let Some((lo, hi)) = self.port_either
            && !(meta.src_port >= lo && meta.src_port <= hi)
            && !(meta.dst_port >= lo && meta.dst_port <= hi)
        {
            return false;
        }
        if let Some((lo, hi)) = self.src_port
            && !(meta.src_port >= lo && meta.src_port <= hi)
        {
            return false;
        }
        if let Some((lo, hi)) = self.dst_port
            && !(meta.dst_port >= lo && meta.dst_port <= hi)
        {
            return false;
        }
        if let Some(p) = self.proto
            && meta.proto != p
        {
            return false;
        }
        if self.tcp_flags_all != 0 && (meta.tcp_flags & self.tcp_flags_all) != self.tcp_flags_all {
            return false;
        }
        if self.derived_any_mask != 0 && (derived_flags & self.derived_any_mask) == 0 {
            return false;
        }
        if let Some(fid) = self.flow_id
            && flow_id != fid
        {
            return false;
        }
        true
    }
}

/// Full decoded block across all 18 columns (used by unit/corruption tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnBlock {
    pub ts_min: u64,
    pub ts_max: u64,
    pub packet_count: u32,
    pub ts_us: Vec<u64>,
    pub wire_len: Vec<u32>,
    pub payload_len: Vec<u32>,
    pub src_ip: Vec<u32>,
    pub dst_ip: Vec<u32>,
    pub seq: Vec<u32>,
    pub ack: Vec<u32>,
    pub flow_id: Vec<u32>,
    pub src_port: Vec<u16>,
    pub dst_port: Vec<u16>,
    pub window: Vec<u16>,
    pub cap_len: Vec<u16>,
    pub proto: Vec<u8>,
    pub tcp_flags: Vec<u8>,
    pub meta_flags: Vec<u8>,
    pub derived_flags: Vec<u8>,
    pub ttl: Vec<u8>,
    pub dns_rcode: Vec<u8>,
}

/// One materialized packet row returned by `SegmentReader::scan`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScannedRow {
    pub meta: PacketMeta,
    pub flow_id: u32,
    pub derived_flags: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CursorScanRow {
    pub global_seq: u32,
    pub row: ScannedRow,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorScanResult {
    pub rows: Vec<CursorScanRow>,
    pub has_more: bool,
    pub next_cursor_ts_us: u64,
    pub next_cursor_seq: u32,
    pub scanned_blocks: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryReport {
    pub recovered_blocks: usize,
    pub total_packets: u64,
    pub truncated_tail_bytes: u64,
}

/// Returns the skew-safe candidate index range inside `entries` for `[t0, t1]`.
///
/// Uses monotonic envelopes `max_ts_prefix` (left) and `min_ts_suffix` (right)
/// so blocks with out-of-order / NTP-skewed timestamps are never missed.
pub fn find_blocks_range(entries: &[BlockIndexEntry], t0: u64, t1: u64) -> Range<usize> {
    if entries.is_empty() || t0 > t1 {
        return 0..0;
    }
    let lo = entries.partition_point(|e| e.max_ts_prefix < t0);
    let hi = entries.partition_point(|e| e.min_ts_suffix <= t1);
    if lo >= hi { 0..0 } else { lo..hi }
}

/// Positional `.nchr` v1 segment reader with 128 MiB column LRU cache.
pub struct SegmentReader {
    file: File,
    file_len: u64,
    header: FileHeader,
    blocks: Vec<BlockIndexEntry>,
    block_row_offsets: Vec<u32>,
    is_monotonic: bool,
    cache: Mutex<LruColumnCache>,
}

impl std::fmt::Debug for SegmentReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SegmentReader")
            .field("file_len", &self.file_len)
            .field("blocks", &self.blocks.len())
            .field("is_monotonic", &self.is_monotonic)
            .finish()
    }
}

impl SegmentReader {
    /// Opens an `.nchr` v1 file using Footer/Trailer fast path, falling back to block-scan if unsealed.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let file = File::open(path)?;
        let file_len = file.metadata()?.len();
        if file_len < FILE_HEADER_LEN as u64 {
            return Err(StoreError::Truncated("file header"));
        }
        let mut hdr_buf = [0u8; FILE_HEADER_LEN];
        read_exact_at(&file, 0, &mut hdr_buf)?;
        let header = FileHeader::decode(&hdr_buf)?;

        let (blocks, is_monotonic) = if let Some(fast) = try_read_footer(&file, file_len)? {
            fast
        } else {
            let (scanned, _) = scan_valid_blocks(&file, file_len)?;
            let mono = check_monotonic(&scanned);
            (scanned, mono)
        };

        let mut block_row_offsets = Vec::with_capacity(blocks.len());
        let mut acc = 0u32;
        for b in &blocks {
            block_row_offsets.push(acc);
            acc = acc.saturating_add(b.packet_count);
        }

        Ok(Self {
            file,
            file_len,
            header,
            blocks,
            block_row_offsets,
            is_monotonic,
            cache: Mutex::new(LruColumnCache::new(DEFAULT_CACHE_CAPACITY_BYTES)),
        })
    }

    pub fn header(&self) -> FileHeader {
        self.header
    }

    pub fn blocks(&self) -> &[BlockIndexEntry] {
        &self.blocks
    }

    pub fn is_monotonic(&self) -> bool {
        self.is_monotonic
    }

    pub fn clear_cache(&self) {
        if let Ok(mut g) = self.cache.lock() {
            g.clear();
        }
    }

    pub fn cache_used_bytes(&self) -> usize {
        self.cache.lock().map_or(0, |g| g.used_bytes())
    }

    /// Reads, validates all 3 CRC32C stages (plus zero padding), and decodes one full block.
    pub fn read_block(&self, entry: &BlockIndexEntry) -> Result<ColumnBlock, StoreError> {
        self.read_block_at(entry.block_offset)
    }

    /// Reads and validates a block at `offset`, checking preamble/dir/column CRCs and alignment pad.
    pub fn read_block_at(&self, offset: u64) -> Result<ColumnBlock, StoreError> {
        let (preamble, entries) =
            read_and_validate_block_header(&self.file, self.file_len, offset)?;
        let body_len = preamble.body_padded_len as usize;
        let dir_bytes = usize::from(preamble.col_count) * COL_DIR_ENTRY_LEN;
        let body_start = offset + BLOCK_PREAMBLE_LEN as u64;
        let payload_len = body_len - dir_bytes;
        let mut payload = vec![0u8; payload_len];
        read_exact_at(&self.file, body_start + dir_bytes as u64, &mut payload)?;

        // Check alignment zero-padding between dir & first col and between chunks
        let mut prev_abs_end = align8(BLOCK_PREAMBLE_LEN + dir_bytes);
        if payload[..(prev_abs_end - BLOCK_PREAMBLE_LEN - dir_bytes)]
            .iter()
            .any(|&b| b != 0)
        {
            return Err(StoreError::CorruptLayout("non-zero directory padding"));
        }

        let base_off = BLOCK_PREAMBLE_LEN + dir_bytes;
        let count = preamble.packet_count as usize;
        let mut decoded_cols: [Option<DecodedCol>; ColId::COUNT] = Default::default();

        for d in &entries {
            let rel_start = (d.offset_in_block as usize) - base_off;
            if rel_start > (prev_abs_end - base_off)
                && payload[(prev_abs_end - base_off)..rel_start]
                    .iter()
                    .any(|&b| b != 0)
            {
                return Err(StoreError::CorruptLayout("non-zero inter-column padding"));
            }
            let rel_end = rel_start + (d.compressed_len as usize);
            let chunk = &payload[rel_start..rel_end];
            let actual_crc = crc32c::crc32c(chunk);
            if actual_crc != d.col_crc32c {
                return Err(StoreError::ColumnCrcMismatch {
                    col_id: d.col_id,
                    expected: d.col_crc32c,
                    actual: actual_crc,
                });
            }
            let pad_end = align8(rel_end);
            if pad_end > rel_end && payload[rel_end..pad_end].iter().any(|&b| b != 0) {
                return Err(StoreError::CorruptLayout(
                    "non-zero trailing column padding",
                ));
            }
            prev_abs_end = base_off + pad_end;

            if let Some(col_id) = ColId::from_u16(d.col_id) {
                let raw =
                    decompress_if_needed(chunk, d.codec, d.uncompressed_len).map_err(|err| {
                        StoreError::Codec {
                            col_id: d.col_id,
                            err,
                        }
                    })?;
                let col = decode_col_by_id(col_id, &raw, count, d.encoding).map_err(|err| {
                    StoreError::Codec {
                        col_id: d.col_id,
                        err,
                    }
                })?;
                decoded_cols[col_id as usize] = Some(col);
            }
        }

        if prev_abs_end < BLOCK_PREAMBLE_LEN + body_len
            && payload[(prev_abs_end - base_off)..].iter().any(|&b| b != 0)
        {
            return Err(StoreError::CorruptLayout("non-zero block trailing padding"));
        }

        Ok(ColumnBlock {
            ts_min: preamble.ts_min,
            ts_max: preamble.ts_max,
            packet_count: preamble.packet_count,
            ts_us: take_u64_decoded(&mut decoded_cols, ColId::TsUs)?,
            wire_len: take_u32_decoded(&mut decoded_cols, ColId::WireLen)?,
            payload_len: take_u32_decoded(&mut decoded_cols, ColId::PayloadLen)?,
            src_ip: take_u32_decoded(&mut decoded_cols, ColId::SrcIp)?,
            dst_ip: take_u32_decoded(&mut decoded_cols, ColId::DstIp)?,
            seq: take_u32_decoded(&mut decoded_cols, ColId::Seq)?,
            ack: take_u32_decoded(&mut decoded_cols, ColId::Ack)?,
            flow_id: take_u32_decoded(&mut decoded_cols, ColId::FlowId)?,
            src_port: take_u16_decoded(&mut decoded_cols, ColId::SrcPort)?,
            dst_port: take_u16_decoded(&mut decoded_cols, ColId::DstPort)?,
            window: take_u16_decoded(&mut decoded_cols, ColId::Window)?,
            cap_len: take_u16_decoded(&mut decoded_cols, ColId::CapLen)?,
            proto: take_u8_decoded(&mut decoded_cols, ColId::Proto)?,
            tcp_flags: take_u8_decoded(&mut decoded_cols, ColId::TcpFlags)?,
            meta_flags: take_u8_decoded(&mut decoded_cols, ColId::MetaFlags)?,
            derived_flags: take_u8_decoded(&mut decoded_cols, ColId::DerivedFlags)?,
            ttl: take_u8_decoded(&mut decoded_cols, ColId::Ttl)?,
            dns_rcode: take_u8_decoded(&mut decoded_cols, ColId::DnsRcode)?,
        })
    }

    fn load_col(
        &self,
        block_idx: usize,
        entry: &BlockIndexEntry,
        dirs: &[ColumnDirEntry],
        col_id: ColId,
    ) -> Result<Arc<DecodedCol>, StoreError> {
        let key = (self.header.segment_id, block_idx, col_id as u16);
        if let Ok(mut cache) = self.cache.lock()
            && let Some(hit) = cache.get(key)
        {
            return Ok(hit);
        }

        let d = dirs
            .iter()
            .find(|e| e.col_id == col_id as u16)
            .ok_or(StoreError::MissingColumn(col_id))?;
        let mut raw_comp = vec![0u8; d.compressed_len as usize];
        read_exact_at(
            &self.file,
            entry.block_offset + u64::from(d.offset_in_block),
            &mut raw_comp,
        )?;
        let actual_crc = crc32c::crc32c(&raw_comp);
        if actual_crc != d.col_crc32c {
            return Err(StoreError::ColumnCrcMismatch {
                col_id: d.col_id,
                expected: d.col_crc32c,
                actual: actual_crc,
            });
        }
        let raw = decompress_if_needed(&raw_comp, d.codec, d.uncompressed_len).map_err(|err| {
            StoreError::Codec {
                col_id: d.col_id,
                err,
            }
        })?;
        let col = decode_col_by_id(col_id, &raw, entry.packet_count as usize, d.encoding).map_err(
            |err| StoreError::Codec {
                col_id: d.col_id,
                err,
            },
        )?;
        let arc = Arc::new(col);
        if let Ok(mut cache) = self.cache.lock() {
            cache.insert(key, Arc::clone(&arc));
        }
        Ok(arc)
    }

    /// Scans `[t0, t1]` matching `filter` using skew-safe block pruning + late materialization.
    pub fn scan(
        &self,
        t0: u64,
        t1: u64,
        filter: &QueryFilter,
        limit: usize,
    ) -> Result<Vec<ScannedRow>, StoreError> {
        if limit == 0 || t0 > t1 {
            return Ok(Vec::new());
        }
        let cand_range = find_blocks_range(&self.blocks, t0, t1);
        let mut results = Vec::new();
        let mut cancel_fn = || false;
        self.scan_into_with_cancel(
            cand_range,
            t0,
            t1,
            filter,
            limit,
            &mut results,
            &mut cancel_fn,
        )?;
        Ok(results)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn scan_with_cancel<F: FnMut() -> bool>(
        &self,
        t0: u64,
        t1: u64,
        filter: &QueryFilter,
        limit: usize,
        mut is_cancelled: F,
    ) -> Result<Vec<ScannedRow>, StoreError> {
        if limit == 0 || t0 > t1 {
            return Ok(Vec::new());
        }
        let cand_range = find_blocks_range(&self.blocks, t0, t1);
        let mut results = Vec::new();
        self.scan_into_with_cancel(
            cand_range,
            t0,
            t1,
            filter,
            limit,
            &mut results,
            &mut is_cancelled,
        )?;
        Ok(results)
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_into_with_cancel<F: FnMut() -> bool>(
        &self,
        cand_range: Range<usize>,
        t0: u64,
        t1: u64,
        filter: &QueryFilter,
        limit: usize,
        results: &mut Vec<ScannedRow>,
        is_cancelled: &mut F,
    ) -> Result<(), StoreError> {
        let mut mask = [0u64; MAX_BLOCK_ROWS / 64];

        for block_idx in cand_range {
            if is_cancelled() {
                break;
            }
            let entry = &self.blocks[block_idx];
            if entry.ts_max < t0 || entry.ts_min > t1 || !filter.block_might_match(entry) {
                continue;
            }

            let (_preamble, dirs) =
                read_and_validate_block_header(&self.file, self.file_len, entry.block_offset)?;
            let count = entry.packet_count as usize;
            let words = count.div_ceil(64);
            mask[..words].fill(0);

            // Stage 1: Predicate evaluation over ts_us + filtered columns ONLY (late materialization)
            let ts_col = self.load_col(block_idx, entry, &dirs, ColId::TsUs)?;
            let ts_slice = ts_col.as_u64()?;
            let mut any_hit = false;
            for (i, &t) in ts_slice.iter().enumerate() {
                if t >= t0 && t <= t1 {
                    mask[i >> 6] |= 1u64 << (i & 63);
                    any_hit = true;
                }
            }
            if !any_hit {
                continue;
            }

            if filter.ip_either.is_some() || filter.src_ip.is_some() || filter.dst_ip.is_some() {
                let sip_c = self.load_col(block_idx, entry, &dirs, ColId::SrcIp)?;
                let dip_c = self.load_col(block_idx, entry, &dirs, ColId::DstIp)?;
                let sip = sip_c.as_u32()?;
                let dip = dip_c.as_u32()?;
                let mut kept = false;
                for (w_idx, word) in mask[..words].iter_mut().enumerate() {
                    let mut m = *word;
                    let mut next = 0u64;
                    while m != 0 {
                        let b = m.trailing_zeros() as usize;
                        let r = (w_idx << 6) + b;
                        let ok = filter
                            .ip_either
                            .is_none_or(|(n, p)| ip_eq(sip[r], n, p) || ip_eq(dip[r], n, p))
                            && filter.src_ip.is_none_or(|(n, p)| ip_eq(sip[r], n, p))
                            && filter.dst_ip.is_none_or(|(n, p)| ip_eq(dip[r], n, p));
                        if ok {
                            next |= 1u64 << b;
                            kept = true;
                        }
                        m &= m - 1;
                    }
                    *word = next;
                }
                if !kept {
                    continue;
                }
            }

            if filter.port_either.is_some()
                || filter.src_port.is_some()
                || filter.dst_port.is_some()
            {
                let sp_c = self.load_col(block_idx, entry, &dirs, ColId::SrcPort)?;
                let dp_c = self.load_col(block_idx, entry, &dirs, ColId::DstPort)?;
                let sp = sp_c.as_u16()?;
                let dp = dp_c.as_u16()?;
                let mut kept = false;
                for (w_idx, word) in mask[..words].iter_mut().enumerate() {
                    let mut m = *word;
                    let mut next = 0u64;
                    while m != 0 {
                        let b = m.trailing_zeros() as usize;
                        let r = (w_idx << 6) + b;
                        let ok = filter.port_either.is_none_or(|(lo, hi)| {
                            (sp[r] >= lo && sp[r] <= hi) || (dp[r] >= lo && dp[r] <= hi)
                        }) && filter
                            .src_port
                            .is_none_or(|(lo, hi)| sp[r] >= lo && sp[r] <= hi)
                            && filter
                                .dst_port
                                .is_none_or(|(lo, hi)| dp[r] >= lo && dp[r] <= hi);
                        if ok {
                            next |= 1u64 << b;
                            kept = true;
                        }
                        m &= m - 1;
                    }
                    *word = next;
                }
                if !kept {
                    continue;
                }
            }

            if let Some(p) = filter.proto {
                let pr_c = self.load_col(block_idx, entry, &dirs, ColId::Proto)?;
                let pr = pr_c.as_u8()?;
                if !filter_mask(&mut mask[..words], |r| pr[r] == p) {
                    continue;
                }
            }

            if filter.tcp_flags_all != 0 {
                let fl_c = self.load_col(block_idx, entry, &dirs, ColId::TcpFlags)?;
                let fl = fl_c.as_u8()?;
                let need = filter.tcp_flags_all;
                if !filter_mask(&mut mask[..words], |r| (fl[r] & need) == need) {
                    continue;
                }
            }

            if filter.derived_any_mask != 0 {
                let df_c = self.load_col(block_idx, entry, &dirs, ColId::DerivedFlags)?;
                let df = df_c.as_u8()?;
                let need = filter.derived_any_mask;
                if !filter_mask(&mut mask[..words], |r| (df[r] & need) != 0) {
                    continue;
                }
            }

            if let Some(fid) = filter.flow_id {
                let fi_c = self.load_col(block_idx, entry, &dirs, ColId::FlowId)?;
                let fi = fi_c.as_u32()?;
                if !filter_mask(&mut mask[..words], |r| fi[r] == fid) {
                    continue;
                }
            }

            // Stage 2: Late materialization — load remaining columns ONLY for surviving blocks!
            let wire_len_c = self.load_col(block_idx, entry, &dirs, ColId::WireLen)?;
            let payload_len_c = self.load_col(block_idx, entry, &dirs, ColId::PayloadLen)?;
            let src_ip_c = self.load_col(block_idx, entry, &dirs, ColId::SrcIp)?;
            let dst_ip_c = self.load_col(block_idx, entry, &dirs, ColId::DstIp)?;
            let seq_c = self.load_col(block_idx, entry, &dirs, ColId::Seq)?;
            let ack_c = self.load_col(block_idx, entry, &dirs, ColId::Ack)?;
            let flow_id_c = self.load_col(block_idx, entry, &dirs, ColId::FlowId)?;
            let src_port_c = self.load_col(block_idx, entry, &dirs, ColId::SrcPort)?;
            let dst_port_c = self.load_col(block_idx, entry, &dirs, ColId::DstPort)?;
            let window_c = self.load_col(block_idx, entry, &dirs, ColId::Window)?;
            let cap_len_c = self.load_col(block_idx, entry, &dirs, ColId::CapLen)?;
            let proto_c = self.load_col(block_idx, entry, &dirs, ColId::Proto)?;
            let tcp_flags_c = self.load_col(block_idx, entry, &dirs, ColId::TcpFlags)?;
            let meta_flags_c = self.load_col(block_idx, entry, &dirs, ColId::MetaFlags)?;
            let derived_flags_c = self.load_col(block_idx, entry, &dirs, ColId::DerivedFlags)?;
            let ttl_c = self.load_col(block_idx, entry, &dirs, ColId::Ttl)?;
            let dns_rcode_c = self.load_col(block_idx, entry, &dirs, ColId::DnsRcode)?;

            let wl = wire_len_c.as_u32()?;
            let pl = payload_len_c.as_u32()?;
            let sip = src_ip_c.as_u32()?;
            let dip = dst_ip_c.as_u32()?;
            let seq = seq_c.as_u32()?;
            let ack = ack_c.as_u32()?;
            let fid = flow_id_c.as_u32()?;
            let sp = src_port_c.as_u16()?;
            let dp = dst_port_c.as_u16()?;
            let win = window_c.as_u16()?;
            let cl = cap_len_c.as_u16()?;
            let pr = proto_c.as_u8()?;
            let fl = tcp_flags_c.as_u8()?;
            let mf = meta_flags_c.as_u8()?;
            let df = derived_flags_c.as_u8()?;
            let ttl = ttl_c.as_u8()?;
            let rcode = dns_rcode_c.as_u8()?;

            for (w_idx, &word) in mask[..words].iter().enumerate() {
                let mut m = word;
                while m != 0 {
                    let b = m.trailing_zeros() as usize;
                    let r = (w_idx << 6) + b;
                    results.push(ScannedRow {
                        meta: PacketMeta {
                            ts_us: ts_slice[r],
                            wire_len: wl[r],
                            payload_len: pl[r],
                            src_ip: sip[r],
                            dst_ip: dip[r],
                            seq: seq[r],
                            ack: ack[r],
                            cap_len: cl[r],
                            src_port: sp[r],
                            dst_port: dp[r],
                            window: win[r],
                            vlan_id: 0,
                            proto: pr[r],
                            tcp_flags: fl[r],
                            ttl: ttl[r],
                            meta_flags: mf[r],
                            dns_rcode: rcode[r],
                            ip_flags: 0,
                        },
                        flow_id: fid[r],
                        derived_flags: df[r],
                    });
                    if results.len() >= limit {
                        return Ok(());
                    }
                    m &= m - 1;
                }
            }
        }
        Ok(())
    }

    /// Scans `[t0, t1]` matching a parsed [`FilterAst`] with keyset pagination and cooperative cancellation.
    pub fn scan_ast_cursor_with_cancel<F: FnMut() -> bool>(
        &self,
        t0: u64,
        t1: u64,
        filter: &FilterAst,
        cursor: Option<(u64, u32)>,
        limit: usize,
        mut is_cancelled: F,
    ) -> Result<CursorScanResult, StoreError> {
        if limit == 0 || t0 > t1 {
            return Ok(CursorScanResult {
                rows: Vec::new(),
                has_more: false,
                next_cursor_ts_us: 0,
                next_cursor_seq: 0,
                scanned_blocks: 0,
            });
        }

        let eff_t0 = match cursor {
            Some((cts, _)) if self.is_monotonic => t0.max(cts),
            _ => t0,
        };
        let cand_range = find_blocks_range(&self.blocks, eff_t0, t1);
        let target_take = limit.saturating_add(1);
        let mut rows = Vec::with_capacity(limit.min(4_096));
        let mut scanned_blocks = 0u64;
        let mut mask = [0u64; MAX_BLOCK_ROWS / 64];

        'blocks: for block_idx in cand_range {
            if is_cancelled() {
                return Err(StoreError::Cancelled);
            }
            let entry = &self.blocks[block_idx];
            if entry.ts_max < eff_t0 || entry.ts_min > t1 || !filter.block_might_match(entry) {
                continue;
            }
            scanned_blocks = scanned_blocks.saturating_add(1);

            let (_preamble, dirs) =
                read_and_validate_block_header(&self.file, self.file_len, entry.block_offset)?;
            let count = entry.packet_count as usize;
            let words = count.div_ceil(64);
            let row_base = self.block_row_offsets.get(block_idx).copied().unwrap_or(0);
            mask[..words].fill(0);

            let ts_col = self.load_col(block_idx, entry, &dirs, ColId::TsUs)?;
            let ts_slice = ts_col.as_u64()?;
            let mut any_hit = false;
            for (i, &t) in ts_slice.iter().enumerate() {
                let gseq = row_base.saturating_add(i as u32);
                let after_cursor = match cursor {
                    Some((cts, cseq)) => t > cts || (t == cts && gseq > cseq),
                    None => true,
                };
                if t >= t0 && t <= t1 && after_cursor {
                    mask[i >> 6] |= 1u64 << (i & 63);
                    any_hit = true;
                }
            }
            if !any_hit {
                continue;
            }

            for clause in &filter.clauses {
                let kept = match *clause {
                    FilterClause::IpEither(net, pfx) => {
                        let sip_c = self.load_col(block_idx, entry, &dirs, ColId::SrcIp)?;
                        let dip_c = self.load_col(block_idx, entry, &dirs, ColId::DstIp)?;
                        let sip = sip_c.as_u32()?;
                        let dip = dip_c.as_u32()?;
                        filter_mask(&mut mask[..words], |r| {
                            ip_matches(sip[r], net, pfx) || ip_matches(dip[r], net, pfx)
                        })
                    }
                    FilterClause::SrcIp(net, pfx) => {
                        let sip_c = self.load_col(block_idx, entry, &dirs, ColId::SrcIp)?;
                        let sip = sip_c.as_u32()?;
                        filter_mask(&mut mask[..words], |r| ip_matches(sip[r], net, pfx))
                    }
                    FilterClause::DstIp(net, pfx) => {
                        let dip_c = self.load_col(block_idx, entry, &dirs, ColId::DstIp)?;
                        let dip = dip_c.as_u32()?;
                        filter_mask(&mut mask[..words], |r| ip_matches(dip[r], net, pfx))
                    }
                    FilterClause::PortEither(lo, hi) => {
                        let sp_c = self.load_col(block_idx, entry, &dirs, ColId::SrcPort)?;
                        let dp_c = self.load_col(block_idx, entry, &dirs, ColId::DstPort)?;
                        let sp = sp_c.as_u16()?;
                        let dp = dp_c.as_u16()?;
                        filter_mask(&mut mask[..words], |r| {
                            (sp[r] >= lo && sp[r] <= hi) || (dp[r] >= lo && dp[r] <= hi)
                        })
                    }
                    FilterClause::SrcPort(lo, hi) => {
                        let sp_c = self.load_col(block_idx, entry, &dirs, ColId::SrcPort)?;
                        let sp = sp_c.as_u16()?;
                        filter_mask(&mut mask[..words], |r| sp[r] >= lo && sp[r] <= hi)
                    }
                    FilterClause::DstPort(lo, hi) => {
                        let dp_c = self.load_col(block_idx, entry, &dirs, ColId::DstPort)?;
                        let dp = dp_c.as_u16()?;
                        filter_mask(&mut mask[..words], |r| dp[r] >= lo && dp[r] <= hi)
                    }
                    FilterClause::Proto(p) => {
                        let pr_c = self.load_col(block_idx, entry, &dirs, ColId::Proto)?;
                        let pr = pr_c.as_u8()?;
                        filter_mask(&mut mask[..words], |r| pr[r] == p)
                    }
                    FilterClause::TcpFlagsAll(need) => {
                        let fl_c = self.load_col(block_idx, entry, &dirs, ColId::TcpFlags)?;
                        let fl = fl_c.as_u8()?;
                        filter_mask(&mut mask[..words], |r| (fl[r] & need) == need)
                    }
                    FilterClause::Retransmit(want) => {
                        let df_c = self.load_col(block_idx, entry, &dirs, ColId::DerivedFlags)?;
                        let df = df_c.as_u8()?;
                        filter_mask(&mut mask[..words], |r| {
                            ((df[r] & crate::flow::derived_flags::ANY_RETX_MASK) != 0) == want
                        })
                    }
                    FilterClause::FlowId(want_id) => {
                        let fi_c = self.load_col(block_idx, entry, &dirs, ColId::FlowId)?;
                        let fi = fi_c.as_u32()?;
                        filter_mask(&mut mask[..words], |r| fi[r] == want_id)
                    }
                };
                if !kept {
                    continue 'blocks;
                }
            }

            if is_cancelled() {
                return Err(StoreError::Cancelled);
            }

            let wire_len_c = self.load_col(block_idx, entry, &dirs, ColId::WireLen)?;
            let payload_len_c = self.load_col(block_idx, entry, &dirs, ColId::PayloadLen)?;
            let src_ip_c = self.load_col(block_idx, entry, &dirs, ColId::SrcIp)?;
            let dst_ip_c = self.load_col(block_idx, entry, &dirs, ColId::DstIp)?;
            let seq_c = self.load_col(block_idx, entry, &dirs, ColId::Seq)?;
            let ack_c = self.load_col(block_idx, entry, &dirs, ColId::Ack)?;
            let flow_id_c = self.load_col(block_idx, entry, &dirs, ColId::FlowId)?;
            let src_port_c = self.load_col(block_idx, entry, &dirs, ColId::SrcPort)?;
            let dst_port_c = self.load_col(block_idx, entry, &dirs, ColId::DstPort)?;
            let window_c = self.load_col(block_idx, entry, &dirs, ColId::Window)?;
            let cap_len_c = self.load_col(block_idx, entry, &dirs, ColId::CapLen)?;
            let proto_c = self.load_col(block_idx, entry, &dirs, ColId::Proto)?;
            let tcp_flags_c = self.load_col(block_idx, entry, &dirs, ColId::TcpFlags)?;
            let meta_flags_c = self.load_col(block_idx, entry, &dirs, ColId::MetaFlags)?;
            let derived_flags_c = self.load_col(block_idx, entry, &dirs, ColId::DerivedFlags)?;
            let ttl_c = self.load_col(block_idx, entry, &dirs, ColId::Ttl)?;
            let dns_rcode_c = self.load_col(block_idx, entry, &dirs, ColId::DnsRcode)?;

            let wl = wire_len_c.as_u32()?;
            let pl = payload_len_c.as_u32()?;
            let sip = src_ip_c.as_u32()?;
            let dip = dst_ip_c.as_u32()?;
            let seq = seq_c.as_u32()?;
            let ack = ack_c.as_u32()?;
            let fid = flow_id_c.as_u32()?;
            let sp = src_port_c.as_u16()?;
            let dp = dst_port_c.as_u16()?;
            let win = window_c.as_u16()?;
            let cl = cap_len_c.as_u16()?;
            let pr = proto_c.as_u8()?;
            let fl = tcp_flags_c.as_u8()?;
            let mf = meta_flags_c.as_u8()?;
            let df = derived_flags_c.as_u8()?;
            let ttl = ttl_c.as_u8()?;
            let rcode = dns_rcode_c.as_u8()?;

            for (w_idx, &word) in mask[..words].iter().enumerate() {
                let mut m = word;
                while m != 0 {
                    let b = m.trailing_zeros() as usize;
                    let r = (w_idx << 6) + b;
                    rows.push(CursorScanRow {
                        global_seq: row_base.saturating_add(r as u32),
                        row: ScannedRow {
                            meta: PacketMeta {
                                ts_us: ts_slice[r],
                                wire_len: wl[r],
                                payload_len: pl[r],
                                src_ip: sip[r],
                                dst_ip: dip[r],
                                seq: seq[r],
                                ack: ack[r],
                                cap_len: cl[r],
                                src_port: sp[r],
                                dst_port: dp[r],
                                window: win[r],
                                vlan_id: 0,
                                proto: pr[r],
                                tcp_flags: fl[r],
                                ttl: ttl[r],
                                meta_flags: mf[r],
                                dns_rcode: rcode[r],
                                ip_flags: 0,
                            },
                            flow_id: fid[r],
                            derived_flags: df[r],
                        },
                    });
                    if rows.len() >= target_take {
                        break 'blocks;
                    }
                    m &= m - 1;
                }
            }
        }

        let has_more = rows.len() > limit;
        if has_more {
            rows.truncate(limit);
        }
        let (next_cursor_ts_us, next_cursor_seq) = if has_more {
            rows.last()
                .map_or((0, 0), |last| (last.row.meta.ts_us, last.global_seq))
        } else {
            (0, 0)
        };

        Ok(CursorScanResult {
            rows,
            has_more,
            next_cursor_ts_us,
            next_cursor_seq,
            scanned_blocks,
        })
    }
}

#[inline]
fn ip_eq(ip: u32, net: u32, prefix: u8) -> bool {
    QueryFilter::ip_matches(ip, net, prefix)
}

#[inline]
fn filter_mask<F: Fn(usize) -> bool>(words: &mut [u64], pred: F) -> bool {
    let mut kept = false;
    for (w_idx, word) in words.iter_mut().enumerate() {
        let mut m = *word;
        let mut next = 0u64;
        while m != 0 {
            let b = m.trailing_zeros() as usize;
            let r = (w_idx << 6) + b;
            if pred(r) {
                next |= 1u64 << b;
                kept = true;
            }
            m &= m - 1;
        }
        *word = next;
    }
    kept
}

/// Walks an unsealed or crashed `.nchr` v1 segment, truncates any corrupt tail, and seals it with Footer + Trailer.
///
/// Idempotent: calling this on an already valid sealed segment returns `truncated_tail_bytes = 0` without modifying the file.
pub fn recover_and_seal_segment(path: impl AsRef<Path>) -> Result<RecoveryReport, StoreError> {
    let path = path.as_ref();
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    let file_len = file.metadata()?.len();
    if file_len < FILE_HEADER_LEN as u64 {
        return Err(StoreError::Truncated("file header"));
    }
    let mut hdr_buf = [0u8; FILE_HEADER_LEN];
    read_exact_at(&file, 0, &mut hdr_buf)?;
    let _hdr = FileHeader::decode(&hdr_buf)?;

    if let Ok(Some((blocks, _))) = try_read_footer(&file, file_len) {
        let total_packets: u64 = blocks.iter().map(|b| u64::from(b.packet_count)).sum();
        return Ok(RecoveryReport {
            recovered_blocks: blocks.len(),
            total_packets,
            truncated_tail_bytes: 0,
        });
    }

    let (mut blocks, last_good_end) = scan_valid_blocks(&file, file_len)?;
    let truncated_tail_bytes = file_len.saturating_sub(last_good_end);
    if truncated_tail_bytes > 0 {
        file.set_len(last_good_end)?;
    }

    let aligned_end = align8_u64(last_good_end);
    file.seek(SeekFrom::Start(last_good_end))?;
    if aligned_end > last_good_end {
        let pad = [0u8; 8];
        file.write_all(&pad[..(aligned_end - last_good_end) as usize])?;
    }

    populate_min_ts_suffix(&mut blocks);
    let total_packets: u64 = blocks.iter().map(|b| u64::from(b.packet_count)).sum();
    let is_monotonic = check_monotonic(&blocks);
    write_footer_and_trailer(&mut file, aligned_end, &blocks, is_monotonic)?;
    file.sync_data()?;

    Ok(RecoveryReport {
        recovered_blocks: blocks.len(),
        total_packets,
        truncated_tail_bytes,
    })
}

pub(crate) fn populate_min_ts_suffix(blocks: &mut [BlockIndexEntry]) {
    let mut suffix_min = u64::MAX;
    for entry in blocks.iter_mut().rev() {
        suffix_min = suffix_min.min(entry.ts_min);
        entry.min_ts_suffix = suffix_min;
    }
}

pub(crate) fn check_monotonic(blocks: &[BlockIndexEntry]) -> bool {
    let mut prev_max = 0u64;
    for (i, b) in blocks.iter().enumerate() {
        if i > 0 && b.ts_min < prev_max {
            return false;
        }
        prev_max = b.ts_max;
    }
    true
}

pub(crate) fn write_footer_and_trailer(
    file: &mut File,
    footer_offset: u64,
    blocks: &[BlockIndexEntry],
    is_monotonic: bool,
) -> Result<u64, StoreError> {
    let block_count = blocks.len() as u32;
    let total_packets: u64 = blocks.iter().map(|b| u64::from(b.packet_count)).sum();
    let seg_ts_min = blocks.iter().map(|b| b.ts_min).min().unwrap_or(0);
    let seg_ts_max = blocks.iter().map(|b| b.ts_max).max().unwrap_or(0);

    let footer_body_len = FOOTER_HEADER_LEN + blocks.len() * FOOTER_ENTRY_LEN;
    let mut footer_buf = Vec::with_capacity(footer_body_len + FOOTER_TAIL_LEN);

    let mut fh = [0u8; FOOTER_HEADER_LEN];
    fh[0..4].copy_from_slice(&FOOTER_MAGIC);
    fh[4..8].copy_from_slice(&block_count.to_le_bytes());
    fh[8..16].copy_from_slice(&total_packets.to_le_bytes());
    fh[16..24].copy_from_slice(&seg_ts_min.to_le_bytes());
    fh[24..32].copy_from_slice(&seg_ts_max.to_le_bytes());
    fh[32] = u8::from(is_monotonic);
    fh[36..40].copy_from_slice(&(FOOTER_ENTRY_LEN as u32).to_le_bytes());
    footer_buf.extend_from_slice(&fh);

    for entry in blocks {
        footer_buf.extend_from_slice(&entry.encode());
    }

    let footer_crc = crc32c::crc32c(&footer_buf);
    footer_buf.extend_from_slice(&footer_crc.to_le_bytes());
    footer_buf.extend_from_slice(&0u32.to_le_bytes());

    let footer_len = footer_buf.len() as u64;
    let mut tr = [0u8; TRAILER_LEN];
    tr[0..8].copy_from_slice(&footer_offset.to_le_bytes());
    tr[8..16].copy_from_slice(&footer_len.to_le_bytes());
    tr[16..20].copy_from_slice(&block_count.to_le_bytes());
    let tr_crc = crc32c::crc32c(&tr[0..24]);
    tr[24..28].copy_from_slice(&tr_crc.to_le_bytes());
    tr[28..32].copy_from_slice(&TRAILER_MAGIC);

    file.write_all(&footer_buf)?;
    file.write_all(&tr)?;
    file.flush()?;
    Ok(footer_offset + footer_len + TRAILER_LEN as u64)
}

fn try_read_footer(
    file: &File,
    file_len: u64,
) -> Result<Option<(Vec<BlockIndexEntry>, bool)>, StoreError> {
    if file_len < (FILE_HEADER_LEN + TRAILER_LEN) as u64 {
        return Ok(None);
    }
    let mut tr = [0u8; TRAILER_LEN];
    read_exact_at(file, file_len - TRAILER_LEN as u64, &mut tr)?;
    if tr[28..32] != TRAILER_MAGIC {
        return Ok(None);
    }
    let expected_tr_crc = u32::from_le_bytes([tr[24], tr[25], tr[26], tr[27]]);
    if crc32c::crc32c(&tr[0..24]) != expected_tr_crc {
        return Ok(None);
    }
    let footer_offset =
        u64::from_le_bytes([tr[0], tr[1], tr[2], tr[3], tr[4], tr[5], tr[6], tr[7]]);
    let footer_len =
        u64::from_le_bytes([tr[8], tr[9], tr[10], tr[11], tr[12], tr[13], tr[14], tr[15]]);
    let block_count = u32::from_le_bytes([tr[16], tr[17], tr[18], tr[19]]) as usize;

    let expected_entries_bytes = block_count
        .checked_mul(FOOTER_ENTRY_LEN)
        .ok_or(StoreError::CorruptLayout("footer block_count overflow"))?;
    let expected_footer_len = (FOOTER_HEADER_LEN as u64)
        .checked_add(expected_entries_bytes as u64)
        .and_then(|v| v.checked_add(FOOTER_TAIL_LEN as u64))
        .ok_or(StoreError::CorruptLayout("footer length overflow"))?;
    if footer_offset < FILE_HEADER_LEN as u64
        || footer_len != expected_footer_len
        || footer_offset.checked_add(footer_len) != Some(file_len - TRAILER_LEN as u64)
    {
        return Ok(None);
    }

    let mut fbuf = vec![0u8; footer_len as usize];
    read_exact_at(file, footer_offset, &mut fbuf)?;
    let expected_fcrc = u32::from_le_bytes(
        fbuf[fbuf.len() - 8..fbuf.len() - 4]
            .try_into()
            .map_err(|_| StoreError::Truncated("footer crc"))?,
    );
    if crc32c::crc32c(&fbuf[..fbuf.len() - FOOTER_TAIL_LEN]) != expected_fcrc {
        return Err(StoreError::FooterCrcMismatch {
            expected: expected_fcrc,
            actual: crc32c::crc32c(&fbuf[..fbuf.len() - FOOTER_TAIL_LEN]),
        });
    }
    if fbuf[0..4] != FOOTER_MAGIC {
        return Err(StoreError::CorruptLayout("invalid footer magic"));
    }
    let is_monotonic = fbuf[32] != 0;

    let mut entries = Vec::with_capacity(block_count);
    for chunk in fbuf[FOOTER_HEADER_LEN..fbuf.len() - FOOTER_TAIL_LEN]
        .as_chunks::<FOOTER_ENTRY_LEN>()
        .0
    {
        entries.push(BlockIndexEntry::decode(chunk)?);
    }
    Ok(Some((entries, is_monotonic)))
}

fn scan_valid_blocks(
    file: &File,
    file_len: u64,
) -> Result<(Vec<BlockIndexEntry>, u64), StoreError> {
    let mut offset = FILE_HEADER_LEN as u64;
    let mut blocks = Vec::new();
    let mut max_ts_prefix = 0u64;

    while offset + BLOCK_PREAMBLE_LEN as u64 <= file_len {
        let Ok((preamble, dirs)) = read_and_validate_block_header(file, file_len, offset) else {
            break;
        };
        let total = u64::from(BLOCK_PREAMBLE_LEN as u32 + preamble.body_padded_len);
        let Some(end) = offset.checked_add(total) else {
            break;
        };
        if end > file_len {
            break;
        }
        // Verify every column CRC32C during recovery scan so torn tail blocks never sneak in
        let mut all_ok = true;
        for d in &dirs {
            let mut buf = vec![0u8; d.compressed_len as usize];
            if read_exact_at(file, offset + u64::from(d.offset_in_block), &mut buf).is_err()
                || crc32c::crc32c(&buf) != d.col_crc32c
            {
                all_ok = false;
                break;
            }
        }
        if !all_ok {
            break;
        }
        max_ts_prefix = max_ts_prefix.max(preamble.ts_max);
        blocks.push(BlockIndexEntry {
            block_offset: offset,
            block_total_bytes: total as u32,
            packet_count: preamble.packet_count,
            ts_min: preamble.ts_min,
            ts_max: preamble.ts_max,
            max_ts_prefix,
            min_ts_suffix: preamble.ts_min,
            tcp_flag_summary: preamble.tcp_flag_summary,
            proto_summary: preamble.proto_summary,
            derived_summary: preamble.derived_summary,
            block_flags: preamble.block_flags,
        });
        offset = end;
    }

    populate_min_ts_suffix(&mut blocks);
    Ok((blocks, offset))
}

fn read_and_validate_block_header(
    file: &File,
    file_len: u64,
    offset: u64,
) -> Result<(BlockPreamble, Vec<ColumnDirEntry>), StoreError> {
    if !offset.is_multiple_of(8) {
        return Err(StoreError::CorruptLayout("block offset not 8-byte aligned"));
    }
    let preamble_end = offset
        .checked_add(BLOCK_PREAMBLE_LEN as u64)
        .ok_or(StoreError::Truncated("preamble offset overflow"))?;
    if preamble_end > file_len {
        return Err(StoreError::Truncated("block preamble"));
    }
    let mut pre_buf = [0u8; BLOCK_PREAMBLE_LEN];
    read_exact_at(file, offset, &mut pre_buf)?;
    let preamble = BlockPreamble::decode(&pre_buf)?;

    let body_end = preamble_end
        .checked_add(u64::from(preamble.body_padded_len))
        .ok_or(StoreError::Truncated("block body overflow"))?;
    if body_end > file_len {
        return Err(StoreError::Truncated("block body"));
    }

    let dir_len = usize::from(preamble.col_count) * COL_DIR_ENTRY_LEN;
    let mut dir_buf = vec![0u8; dir_len];
    read_exact_at(file, preamble_end, &mut dir_buf)?;
    let dirs = ColumnDirEntry::decode_all(&dir_buf, &preamble)?;
    Ok((preamble, dirs))
}

fn take_u64_decoded(cols: &mut [Option<DecodedCol>], id: ColId) -> Result<Vec<u64>, StoreError> {
    match cols[id as usize]
        .take()
        .ok_or(StoreError::MissingColumn(id))?
    {
        DecodedCol::U64(v) => Ok(v),
        _ => Err(StoreError::CorruptLayout("type mismatch")),
    }
}

fn take_u32_decoded(cols: &mut [Option<DecodedCol>], id: ColId) -> Result<Vec<u32>, StoreError> {
    match cols[id as usize]
        .take()
        .ok_or(StoreError::MissingColumn(id))?
    {
        DecodedCol::U32(v) => Ok(v),
        _ => Err(StoreError::CorruptLayout("type mismatch")),
    }
}

fn take_u16_decoded(cols: &mut [Option<DecodedCol>], id: ColId) -> Result<Vec<u16>, StoreError> {
    match cols[id as usize]
        .take()
        .ok_or(StoreError::MissingColumn(id))?
    {
        DecodedCol::U16(v) => Ok(v),
        _ => Err(StoreError::CorruptLayout("type mismatch")),
    }
}

fn take_u8_decoded(cols: &mut [Option<DecodedCol>], id: ColId) -> Result<Vec<u8>, StoreError> {
    match cols[id as usize]
        .take()
        .ok_or(StoreError::MissingColumn(id))?
    {
        DecodedCol::U8(v) => Ok(v),
        _ => Err(StoreError::CorruptLayout("type mismatch")),
    }
}

fn decode_col_by_id(
    id: ColId,
    raw: &[u8],
    count: usize,
    enc: crate::store::codec::ColEncoding,
) -> Result<DecodedCol, crate::store::codec::CodecError> {
    match id {
        ColId::TsUs => decode_ts_u64(raw, count, enc).map(DecodedCol::U64),
        ColId::WireLen
        | ColId::PayloadLen
        | ColId::SrcIp
        | ColId::DstIp
        | ColId::Seq
        | ColId::Ack
        | ColId::FlowId => decode_u32(raw, count, enc).map(DecodedCol::U32),
        ColId::SrcPort | ColId::DstPort | ColId::Window | ColId::CapLen => {
            decode_u16(raw, count, enc).map(DecodedCol::U16)
        }
        ColId::Proto
        | ColId::TcpFlags
        | ColId::MetaFlags
        | ColId::DerivedFlags
        | ColId::Ttl
        | ColId::DnsRcode => decode_u8(raw, count, enc).map(DecodedCol::U8),
    }
}

#[cfg(unix)]
fn read_exact_at(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, offset)
}

#[cfg(windows)]
fn read_exact_at(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    let mut done = 0usize;
    while done < buf.len() {
        let n = file.seek_read(&mut buf[done..], offset + done as u64)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF during positional read",
            ));
        }
        done += n;
    }
    Ok(())
}

/// Validates and decodes an untrusted in-memory byte slice as either a full `.nchr` v1 segment OR a standalone block.
///
/// Designed for zero-temp-file fuzzing (`fuzz_decode_nchr`): enforces all CRCs and allocation caps before allocating.
pub fn validate_and_decode_nchr_slice(raw: &[u8]) -> Result<usize, StoreError> {
    if raw.len() < FILE_HEADER_LEN {
        return Err(StoreError::Truncated("slice shorter than 64B"));
    }

    if raw.starts_with(&crate::store::format::BLOCK_MAGIC) {
        return decode_single_block_slice(raw).map(|b| b.packet_count as usize);
    }

    let hdr_arr: &[u8; FILE_HEADER_LEN] = raw[..FILE_HEADER_LEN]
        .try_into()
        .map_err(|_| StoreError::Truncated("header"))?;
    let _hdr = FileHeader::decode(hdr_arr)?;

    // Exercise trailer/footer parsing if present at EOF
    if raw.len() >= FILE_HEADER_LEN + TRAILER_LEN {
        let tr = &raw[raw.len() - TRAILER_LEN..];
        if tr[28..32] == TRAILER_MAGIC {
            let expected_tr_crc = u32::from_le_bytes([tr[24], tr[25], tr[26], tr[27]]);
            if crc32c::crc32c(&tr[0..24]) == expected_tr_crc {
                let footer_offset =
                    u64::from_le_bytes([tr[0], tr[1], tr[2], tr[3], tr[4], tr[5], tr[6], tr[7]]);
                let footer_len = u64::from_le_bytes([
                    tr[8], tr[9], tr[10], tr[11], tr[12], tr[13], tr[14], tr[15],
                ]);
                let block_count = u32::from_le_bytes([tr[16], tr[17], tr[18], tr[19]]) as usize;
                if let Some(entries_bytes) = block_count.checked_mul(FOOTER_ENTRY_LEN)
                    && let Some(exp_len) = FOOTER_HEADER_LEN
                        .checked_add(entries_bytes)
                        .and_then(|v| v.checked_add(FOOTER_TAIL_LEN))
                    && footer_len == exp_len as u64
                    && footer_offset >= FILE_HEADER_LEN as u64
                    && footer_offset.checked_add(footer_len)
                        == Some((raw.len() - TRAILER_LEN) as u64)
                {
                    let fo = footer_offset as usize;
                    let fl = footer_len as usize;
                    let fbuf = &raw[fo..fo + fl];
                    if fbuf.len() >= FOOTER_HEADER_LEN + FOOTER_TAIL_LEN
                        && fbuf[0..4] == FOOTER_MAGIC
                    {
                        let expected_fcrc = u32::from_le_bytes(
                            fbuf[fbuf.len() - 8..fbuf.len() - 4]
                                .try_into()
                                .unwrap_or([0; 4]),
                        );
                        if crc32c::crc32c(&fbuf[..fbuf.len() - FOOTER_TAIL_LEN]) == expected_fcrc {
                            for chunk in fbuf[FOOTER_HEADER_LEN..fbuf.len() - FOOTER_TAIL_LEN]
                                .as_chunks::<FOOTER_ENTRY_LEN>()
                                .0
                            {
                                let _ = BlockIndexEntry::decode(chunk)?;
                            }
                        }
                    }
                }
            }
        }
    }

    let mut off = FILE_HEADER_LEN;
    let mut total_rows = 0usize;
    while off.saturating_add(BLOCK_PREAMBLE_LEN) <= raw.len() {
        let Ok(blk) = decode_single_block_slice(&raw[off..]) else {
            break;
        };
        let pre_arr: &[u8; BLOCK_PREAMBLE_LEN] = raw[off..off + BLOCK_PREAMBLE_LEN]
            .try_into()
            .map_err(|_| StoreError::Truncated("preamble"))?;
        let pre = BlockPreamble::decode(pre_arr)?;
        off = off.saturating_add(BLOCK_PREAMBLE_LEN + pre.body_padded_len as usize);
        total_rows = total_rows.saturating_add(blk.packet_count as usize);
    }
    Ok(total_rows)
}

fn decode_single_block_slice(slice: &[u8]) -> Result<ColumnBlock, StoreError> {
    if slice.len() < BLOCK_PREAMBLE_LEN {
        return Err(StoreError::Truncated("block preamble"));
    }
    let pre_arr: &[u8; BLOCK_PREAMBLE_LEN] = slice[..BLOCK_PREAMBLE_LEN]
        .try_into()
        .map_err(|_| StoreError::Truncated("block preamble"))?;
    let preamble = BlockPreamble::decode(pre_arr)?;
    let total_block_bytes = BLOCK_PREAMBLE_LEN
        .checked_add(preamble.body_padded_len as usize)
        .ok_or(StoreError::BodyTooLarge(preamble.body_padded_len))?;
    if slice.len() < total_block_bytes {
        return Err(StoreError::Truncated("block body"));
    }

    let dir_bytes = usize::from(preamble.col_count) * COL_DIR_ENTRY_LEN;
    let dir_slice = &slice[BLOCK_PREAMBLE_LEN..BLOCK_PREAMBLE_LEN + dir_bytes];
    let entries = ColumnDirEntry::decode_all(dir_slice, &preamble)?;
    let payload = &slice[BLOCK_PREAMBLE_LEN + dir_bytes..total_block_bytes];

    let mut prev_abs_end = align8(BLOCK_PREAMBLE_LEN + dir_bytes);
    if payload[..(prev_abs_end - BLOCK_PREAMBLE_LEN - dir_bytes)]
        .iter()
        .any(|&b| b != 0)
    {
        return Err(StoreError::CorruptLayout("non-zero directory padding"));
    }

    let base_off = BLOCK_PREAMBLE_LEN + dir_bytes;
    let count = preamble.packet_count as usize;
    let mut decoded_cols: [Option<DecodedCol>; ColId::COUNT] = Default::default();

    for d in &entries {
        let rel_start = (d.offset_in_block as usize) - base_off;
        if rel_start > (prev_abs_end - base_off)
            && payload[(prev_abs_end - base_off)..rel_start]
                .iter()
                .any(|&b| b != 0)
        {
            return Err(StoreError::CorruptLayout("non-zero inter-column padding"));
        }
        let rel_end = rel_start + (d.compressed_len as usize);
        let chunk = &payload[rel_start..rel_end];
        let actual_crc = crc32c::crc32c(chunk);
        if actual_crc != d.col_crc32c {
            return Err(StoreError::ColumnCrcMismatch {
                col_id: d.col_id,
                expected: d.col_crc32c,
                actual: actual_crc,
            });
        }
        let pad_end = align8(rel_end);
        if pad_end > rel_end && payload[rel_end..pad_end].iter().any(|&b| b != 0) {
            return Err(StoreError::CorruptLayout(
                "non-zero trailing column padding",
            ));
        }
        prev_abs_end = base_off + pad_end;

        if let Some(col_id) = ColId::from_u16(d.col_id) {
            let raw = decompress_if_needed(chunk, d.codec, d.uncompressed_len).map_err(|err| {
                StoreError::Codec {
                    col_id: d.col_id,
                    err,
                }
            })?;
            let col = decode_col_by_id(col_id, &raw, count, d.encoding).map_err(|err| {
                StoreError::Codec {
                    col_id: d.col_id,
                    err,
                }
            })?;
            decoded_cols[col_id as usize] = Some(col);
        }
    }

    if prev_abs_end < total_block_bytes
        && payload[(prev_abs_end - base_off)..].iter().any(|&b| b != 0)
    {
        return Err(StoreError::CorruptLayout("non-zero block trailing padding"));
    }

    Ok(ColumnBlock {
        ts_min: preamble.ts_min,
        ts_max: preamble.ts_max,
        packet_count: preamble.packet_count,
        ts_us: take_u64_decoded(&mut decoded_cols, ColId::TsUs)?,
        wire_len: take_u32_decoded(&mut decoded_cols, ColId::WireLen)?,
        payload_len: take_u32_decoded(&mut decoded_cols, ColId::PayloadLen)?,
        src_ip: take_u32_decoded(&mut decoded_cols, ColId::SrcIp)?,
        dst_ip: take_u32_decoded(&mut decoded_cols, ColId::DstIp)?,
        seq: take_u32_decoded(&mut decoded_cols, ColId::Seq)?,
        ack: take_u32_decoded(&mut decoded_cols, ColId::Ack)?,
        flow_id: take_u32_decoded(&mut decoded_cols, ColId::FlowId)?,
        src_port: take_u16_decoded(&mut decoded_cols, ColId::SrcPort)?,
        dst_port: take_u16_decoded(&mut decoded_cols, ColId::DstPort)?,
        window: take_u16_decoded(&mut decoded_cols, ColId::Window)?,
        cap_len: take_u16_decoded(&mut decoded_cols, ColId::CapLen)?,
        proto: take_u8_decoded(&mut decoded_cols, ColId::Proto)?,
        tcp_flags: take_u8_decoded(&mut decoded_cols, ColId::TcpFlags)?,
        meta_flags: take_u8_decoded(&mut decoded_cols, ColId::MetaFlags)?,
        derived_flags: take_u8_decoded(&mut decoded_cols, ColId::DerivedFlags)?,
        ttl: take_u8_decoded(&mut decoded_cols, ColId::Ttl)?,
        dns_rcode: take_u8_decoded(&mut decoded_cols, ColId::DnsRcode)?,
    })
}

/// Multi-segment query reader supporting cross-seam `(cursor_ts, cursor_seq)` pagination and open-handle retention safety.
#[derive(Debug, Clone, Default)]
pub struct MultiSegmentReader {
    segments: Vec<Arc<SegmentReader>>,
    seg_row_bases: Vec<u32>,
}

impl MultiSegmentReader {
    pub fn new(segments: Vec<Arc<SegmentReader>>) -> Self {
        let mut seg_row_bases = Vec::with_capacity(segments.len());
        let mut acc = 0u32;
        for seg in &segments {
            seg_row_bases.push(acc);
            let seg_rows: u32 = seg.blocks().iter().map(|b| b.packet_count).sum();
            acc = acc.saturating_add(seg_rows);
        }
        Self {
            segments,
            seg_row_bases,
        }
    }

    pub fn segments(&self) -> &[Arc<SegmentReader>] {
        &self.segments
    }

    pub fn clear_cache(&self) {
        for seg in &self.segments {
            seg.clear_cache();
        }
    }

    /// Scans `[t0, t1]` seamlessly across all active segments using global `(ts_us, global_seq)` keyset cursoring.
    pub fn scan_ast_cursor_with_cancel<F: FnMut() -> bool>(
        &self,
        t0: u64,
        t1: u64,
        filter: &FilterAst,
        cursor: Option<(u64, u32)>,
        limit: usize,
        mut is_cancelled: F,
    ) -> Result<CursorScanResult, StoreError> {
        if limit == 0 || t0 > t1 || self.segments.is_empty() {
            return Ok(CursorScanResult {
                rows: Vec::new(),
                has_more: false,
                next_cursor_ts_us: 0,
                next_cursor_seq: 0,
                scanned_blocks: 0,
            });
        }

        let target_take = limit.saturating_add(1);
        let mut all_rows = Vec::with_capacity(limit.min(4_096));
        let mut total_scanned_blocks = 0u64;

        for (seg_idx, seg) in self.segments.iter().enumerate() {
            if is_cancelled() {
                return Err(StoreError::Cancelled);
            }
            let base_seq = self.seg_row_bases[seg_idx];
            // Adjust incoming global cursor to segment-local seq only if cursor falls before or inside this segment.
            let local_cursor = cursor.map(|(cts, cseq)| (cts, cseq.saturating_sub(base_seq)));
            let remaining = target_take.saturating_sub(all_rows.len());
            if remaining == 0 {
                break;
            }
            let res = seg.scan_ast_cursor_with_cancel(
                t0,
                t1,
                filter,
                local_cursor,
                remaining,
                &mut is_cancelled,
            )?;
            total_scanned_blocks = total_scanned_blocks.saturating_add(res.scanned_blocks);
            for mut r in res.rows {
                r.global_seq = base_seq.saturating_add(r.global_seq);
                all_rows.push(r);
                if all_rows.len() >= target_take {
                    break;
                }
            }
            if all_rows.len() >= target_take {
                break;
            }
        }

        let has_more = all_rows.len() > limit;
        if has_more {
            all_rows.truncate(limit);
        }
        let (next_cursor_ts_us, next_cursor_seq) = if has_more {
            all_rows
                .last()
                .map_or((0, 0), |last| (last.row.meta.ts_us, last.global_seq))
        } else {
            (0, 0)
        };

        Ok(CursorScanResult {
            rows: all_rows,
            has_more,
            next_cursor_ts_us,
            next_cursor_seq,
            scanned_blocks: total_scanned_blocks,
        })
    }
}
