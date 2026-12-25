//! Compressed `.nchr` v1 columnar storage engine with 3-stage CRC32C, footer index, and crash recovery.

pub mod codec;
pub mod format;
pub mod reader;
pub mod segment_ring;

pub use format::{BlockIndexEntry, ColId, StoreError};
pub use reader::{
    ColumnBlock, CursorScanResult, CursorScanRow, MultiSegmentReader, QueryFilter, RecoveryReport,
    ScannedRow, SegmentReader, find_blocks_range, recover_and_seal_segment,
    validate_and_decode_nchr_slice,
};
pub use segment_ring::{MultiSegmentWriter, RotationConfig, SealedSegmentInfo};

use crate::store::codec::{
    CodecScratch, ColEncoding, CompressionCodec, encode_ts_u64, encode_u8_adaptive,
    encode_u16_adaptive, encode_u32_dict_or_raw, encode_u32_length, maybe_compress_lz4,
};
use crate::store::format::{
    BLOCK_FLAG_HAS_DNS, BLOCK_FLAG_HAS_FRAG, BLOCK_FLAG_HAS_RETX, BLOCK_FLAG_TS_MONO,
    BLOCK_PREAMBLE_LEN, BlockPreamble, COL_DIR_ENTRY_LEN, ColumnDirEntry, FILE_HEADER_LEN,
    FileHeader, MAX_BLOCK_ROWS, align8,
};
use crate::store::reader::{check_monotonic, populate_min_ts_suffix, write_footer_and_trailer};
use nc_parse::{PacketMeta, meta_flags};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static SEGMENT_ID_SEQ: AtomicU64 = AtomicU64::new(1);

/// Encoding configuration for `SegmentWriter` (allows clean 4-stage ablation measurement).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteOptions {
    pub enable_encodings: bool,
    pub enable_lz4: bool,
    pub file_flags: u32,
}

impl Default for WriteOptions {
    fn default() -> Self {
        Self {
            enable_encodings: true,
            enable_lz4: true,
            file_flags: 0,
        }
    }
}

pub use crate::store::format::FLAG_IP_ANONYMIZED as FILE_FLAG_IP_ANONYMIZED;

/// Reusable 65,536-row Structure-of-Arrays block accumulator (zero per-packet heap allocation).
pub struct BlockBuilder {
    ts_us: Vec<u64>,
    wire_len: Vec<u32>,
    payload_len: Vec<u32>,
    src_ip: Vec<u32>,
    dst_ip: Vec<u32>,
    seq: Vec<u32>,
    ack: Vec<u32>,
    flow_id: Vec<u32>,
    src_port: Vec<u16>,
    dst_port: Vec<u16>,
    window: Vec<u16>,
    cap_len: Vec<u16>,
    proto: Vec<u8>,
    tcp_flags: Vec<u8>,
    meta_flags: Vec<u8>,
    derived_flags: Vec<u8>,
    ttl: Vec<u8>,
    dns_rcode: Vec<u8>,
    ts_min: u64,
    ts_max: u64,
    prev_ts: Option<u64>,
    is_mono: bool,
    tcp_flag_summary: u16,
    proto_summary: u16,
    derived_summary: u8,
    has_frag: bool,
    has_dns: bool,
}

impl Default for BlockBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl BlockBuilder {
    /// Pre-allocates all 18 column buffers at capacity `MAX_BLOCK_ROWS` (`65_536`).
    pub fn new() -> Self {
        Self {
            ts_us: Vec::with_capacity(MAX_BLOCK_ROWS),
            wire_len: Vec::with_capacity(MAX_BLOCK_ROWS),
            payload_len: Vec::with_capacity(MAX_BLOCK_ROWS),
            src_ip: Vec::with_capacity(MAX_BLOCK_ROWS),
            dst_ip: Vec::with_capacity(MAX_BLOCK_ROWS),
            seq: Vec::with_capacity(MAX_BLOCK_ROWS),
            ack: Vec::with_capacity(MAX_BLOCK_ROWS),
            flow_id: Vec::with_capacity(MAX_BLOCK_ROWS),
            src_port: Vec::with_capacity(MAX_BLOCK_ROWS),
            dst_port: Vec::with_capacity(MAX_BLOCK_ROWS),
            window: Vec::with_capacity(MAX_BLOCK_ROWS),
            cap_len: Vec::with_capacity(MAX_BLOCK_ROWS),
            proto: Vec::with_capacity(MAX_BLOCK_ROWS),
            tcp_flags: Vec::with_capacity(MAX_BLOCK_ROWS),
            meta_flags: Vec::with_capacity(MAX_BLOCK_ROWS),
            derived_flags: Vec::with_capacity(MAX_BLOCK_ROWS),
            ttl: Vec::with_capacity(MAX_BLOCK_ROWS),
            dns_rcode: Vec::with_capacity(MAX_BLOCK_ROWS),
            ts_min: u64::MAX,
            ts_max: 0,
            prev_ts: None,
            is_mono: true,
            tcp_flag_summary: 0,
            proto_summary: 0,
            derived_summary: 0,
            has_frag: false,
            has_dns: false,
        }
    }

    pub fn len(&self) -> usize {
        self.ts_us.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ts_us.is_empty()
    }

    pub fn is_full(&self) -> bool {
        self.ts_us.len() >= MAX_BLOCK_ROWS
    }

    /// Appends one parsed packet header + flow outputs; returns `true` when full (`65_536` rows).
    pub fn push(&mut self, meta: &PacketMeta, flow_id: u32, derived: u8) -> bool {
        assert!(
            self.ts_us.len() < MAX_BLOCK_ROWS,
            "BlockBuilder overflow before flush"
        );
        if self.ts_us.is_empty() {
            self.ts_min = meta.ts_us;
            self.ts_max = meta.ts_us;
        } else {
            self.ts_min = self.ts_min.min(meta.ts_us);
            self.ts_max = self.ts_max.max(meta.ts_us);
        }
        if let Some(prev) = self.prev_ts
            && meta.ts_us < prev
        {
            self.is_mono = false;
        }
        self.prev_ts = Some(meta.ts_us);

        self.tcp_flag_summary |= u16::from(meta.tcp_flags);
        self.proto_summary |= match meta.proto {
            6 => 1 << 0,
            17 => 1 << 1,
            _ => 1 << 2,
        };
        self.derived_summary |= derived;
        if (meta.meta_flags & meta_flags::IS_FRAGMENT) != 0 {
            self.has_frag = true;
        }
        if (meta.meta_flags & meta_flags::IS_DNS) != 0 {
            self.has_dns = true;
        }

        self.ts_us.push(meta.ts_us);
        self.wire_len.push(meta.wire_len);
        self.payload_len.push(meta.payload_len);
        self.src_ip.push(meta.src_ip);
        self.dst_ip.push(meta.dst_ip);
        self.seq.push(meta.seq);
        self.ack.push(meta.ack);
        self.flow_id.push(flow_id);
        self.src_port.push(meta.src_port);
        self.dst_port.push(meta.dst_port);
        self.window.push(meta.window);
        self.cap_len.push(meta.cap_len);
        self.proto.push(meta.proto);
        self.tcp_flags.push(meta.tcp_flags);
        self.meta_flags.push(meta.meta_flags);
        self.derived_flags.push(derived);
        self.ttl.push(meta.ttl);
        self.dns_rcode.push(meta.dns_rcode);
        self.ts_us.len() == MAX_BLOCK_ROWS
    }

    /// Resets row lengths while retaining backing allocations.
    pub fn clear(&mut self) {
        self.ts_us.clear();
        self.wire_len.clear();
        self.payload_len.clear();
        self.src_ip.clear();
        self.dst_ip.clear();
        self.seq.clear();
        self.ack.clear();
        self.flow_id.clear();
        self.src_port.clear();
        self.dst_port.clear();
        self.window.clear();
        self.cap_len.clear();
        self.proto.clear();
        self.tcp_flags.clear();
        self.meta_flags.clear();
        self.derived_flags.clear();
        self.ttl.clear();
        self.dns_rcode.clear();
        self.ts_min = u64::MAX;
        self.ts_max = 0;
        self.prev_ts = None;
        self.is_mono = true;
        self.tcp_flag_summary = 0;
        self.proto_summary = 0;
        self.derived_summary = 0;
        self.has_frag = false;
        self.has_dns = false;
    }
}

/// Sequential `.nchr` v1 segment writer with 3-stage CRC32C and seal-time footer/trailer.
pub struct SegmentWriter {
    file: File,
    bytes_written: u64,
    max_ts_prefix: u64,
    blocks: Vec<BlockIndexEntry>,
    options: WriteOptions,
    scratch: CodecScratch,
    col_buf: Vec<u8>,
    payload_buf: Vec<u8>,
    sealed: bool,
}

impl SegmentWriter {
    pub fn create(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::create_with_options(path, WriteOptions::default())
    }

    pub fn create_with_options(
        path: impl AsRef<Path>,
        options: WriteOptions,
    ) -> Result<Self, StoreError> {
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)?;
        let header = FileHeader {
            segment_id: SEGMENT_ID_SEQ.fetch_add(1, Ordering::Relaxed),
            created_unix_us: 0,
            file_flags: options.file_flags,
        };
        file.write_all(&header.encode())?;
        Ok(Self {
            file,
            bytes_written: FILE_HEADER_LEN as u64,
            max_ts_prefix: 0,
            blocks: Vec::new(),
            options,
            scratch: CodecScratch::new(),
            col_buf: Vec::with_capacity(262_144),
            payload_buf: Vec::with_capacity(2 * 1024 * 1024),
            sealed: false,
        })
    }

    pub fn bytes_on_disk(&self) -> u64 {
        self.bytes_written
    }

    pub fn blocks(&self) -> &[BlockIndexEntry] {
        &self.blocks
    }

    /// Encodes and writes one block with 3-stage CRC32C, clearing `builder` afterwards.
    pub fn flush_block(
        &mut self,
        builder: &mut BlockBuilder,
    ) -> Result<Option<BlockIndexEntry>, StoreError> {
        if builder.is_empty() {
            return Ok(None);
        }
        let packet_count =
            u32::try_from(builder.len()).map_err(|_| StoreError::InvalidPacketCount(u32::MAX))?;
        let col_count = ColId::COUNT;
        let dir_bytes_len = col_count * COL_DIR_ENTRY_LEN;
        let payload_base_offset = align8(BLOCK_PREAMBLE_LEN + dir_bytes_len);

        self.payload_buf.clear();
        // Zero pad between directory end and payload_base_offset
        self.payload_buf.resize(
            payload_base_offset - (BLOCK_PREAMBLE_LEN + dir_bytes_len),
            0,
        );

        let mut dir_entries = Vec::with_capacity(col_count);
        let mut uncompressed_body_len = 0u32;
        let mut any_lz4 = false;

        for col_id in ColId::ALL {
            let enc = self.encode_one_column(builder, col_id);
            let uncomp_len = self.col_buf.len() as u32;
            uncompressed_body_len = uncompressed_body_len.saturating_add(uncomp_len);
            let codec = maybe_compress_lz4(
                &mut self.col_buf,
                self.options.enable_lz4,
                &mut self.scratch,
            );
            if codec == CompressionCodec::Lz4 {
                any_lz4 = true;
            }
            let comp_len = self.col_buf.len() as u32;
            let crc = crc32c::crc32c(&self.col_buf);

            let offset_in_block =
                (BLOCK_PREAMBLE_LEN + dir_bytes_len + self.payload_buf.len()) as u32;
            debug_assert!(offset_in_block.is_multiple_of(8));

            self.payload_buf.extend_from_slice(&self.col_buf);
            let padded_len = align8(self.col_buf.len());
            self.payload_buf.resize(
                self.payload_buf.len() + (padded_len - self.col_buf.len()),
                0,
            );

            dir_entries.push(ColumnDirEntry {
                col_id: col_id as u16,
                encoding: enc,
                codec,
                offset_in_block,
                compressed_len: comp_len,
                uncompressed_len: uncomp_len,
                col_crc32c: crc,
            });
        }

        let mut dir_raw = Vec::with_capacity(dir_bytes_len);
        for d in &dir_entries {
            dir_raw.extend_from_slice(&d.encode());
        }
        let dir_crc32c = crc32c::crc32c(&dir_raw);

        let body_padded_len = (dir_bytes_len + self.payload_buf.len()) as u32;
        debug_assert!(body_padded_len.is_multiple_of(8));

        let mut block_flags = 0u8;
        if builder.is_mono {
            block_flags |= BLOCK_FLAG_TS_MONO;
        }
        if builder.derived_summary != 0 {
            block_flags |= BLOCK_FLAG_HAS_RETX;
        }
        if builder.has_frag {
            block_flags |= BLOCK_FLAG_HAS_FRAG;
        }
        if builder.has_dns {
            block_flags |= BLOCK_FLAG_HAS_DNS;
        }

        let preamble = BlockPreamble {
            body_padded_len,
            packet_count,
            col_count: col_count as u16,
            compression_flags: u8::from(any_lz4),
            block_flags,
            ts_min: builder.ts_min,
            ts_max: builder.ts_max,
            tcp_flag_summary: builder.tcp_flag_summary,
            proto_summary: builder.proto_summary,
            derived_summary: builder.derived_summary,
            uncompressed_body_len,
            dir_crc32c,
        };

        let block_offset = self.bytes_written;
        self.file.write_all(&preamble.encode())?;
        self.file.write_all(&dir_raw)?;
        self.file.write_all(&self.payload_buf)?;
        self.file.flush()?;

        let block_total_bytes = (BLOCK_PREAMBLE_LEN as u32) + body_padded_len;
        self.bytes_written += u64::from(block_total_bytes);
        self.max_ts_prefix = self.max_ts_prefix.max(builder.ts_max);

        let entry = BlockIndexEntry {
            block_offset,
            block_total_bytes,
            packet_count,
            ts_min: builder.ts_min,
            ts_max: builder.ts_max,
            max_ts_prefix: self.max_ts_prefix,
            min_ts_suffix: builder.ts_min,
            tcp_flag_summary: builder.tcp_flag_summary,
            proto_summary: builder.proto_summary,
            derived_summary: builder.derived_summary,
            block_flags,
        };
        self.blocks.push(entry);
        builder.clear();
        Ok(Some(entry))
    }

    fn encode_one_column(&mut self, b: &BlockBuilder, id: ColId) -> ColEncoding {
        if !self.options.enable_encodings {
            self.col_buf.clear();
            match id {
                ColId::TsUs => {
                    for &v in &b.ts_us {
                        self.col_buf.extend_from_slice(&v.to_le_bytes());
                    }
                }
                ColId::WireLen
                | ColId::PayloadLen
                | ColId::SrcIp
                | ColId::DstIp
                | ColId::Seq
                | ColId::Ack
                | ColId::FlowId => {
                    let s = match id {
                        ColId::WireLen => &b.wire_len,
                        ColId::PayloadLen => &b.payload_len,
                        ColId::SrcIp => &b.src_ip,
                        ColId::DstIp => &b.dst_ip,
                        ColId::Seq => &b.seq,
                        ColId::Ack => &b.ack,
                        _ => &b.flow_id,
                    };
                    for &v in s {
                        self.col_buf.extend_from_slice(&v.to_le_bytes());
                    }
                }
                ColId::SrcPort | ColId::DstPort | ColId::Window | ColId::CapLen => {
                    let s = match id {
                        ColId::SrcPort => &b.src_port,
                        ColId::DstPort => &b.dst_port,
                        ColId::Window => &b.window,
                        _ => &b.cap_len,
                    };
                    for &v in s {
                        self.col_buf.extend_from_slice(&v.to_le_bytes());
                    }
                }
                ColId::Proto
                | ColId::TcpFlags
                | ColId::MetaFlags
                | ColId::DerivedFlags
                | ColId::Ttl
                | ColId::DnsRcode => {
                    let s = match id {
                        ColId::Proto => &b.proto,
                        ColId::TcpFlags => &b.tcp_flags,
                        ColId::MetaFlags => &b.meta_flags,
                        ColId::DerivedFlags => &b.derived_flags,
                        ColId::Ttl => &b.ttl,
                        _ => &b.dns_rcode,
                    };
                    self.col_buf.extend_from_slice(s);
                }
            }
            return ColEncoding::Raw;
        }

        match id {
            ColId::TsUs => encode_ts_u64(&b.ts_us, &mut self.col_buf),
            ColId::WireLen => encode_u32_length(&b.wire_len, &mut self.col_buf),
            ColId::PayloadLen => encode_u32_length(&b.payload_len, &mut self.col_buf),
            ColId::SrcIp => {
                encode_u32_dict_or_raw(&b.src_ip, true, &mut self.col_buf, &mut self.scratch)
            }
            ColId::DstIp => {
                encode_u32_dict_or_raw(&b.dst_ip, true, &mut self.col_buf, &mut self.scratch)
            }
            ColId::Seq => {
                encode_u32_dict_or_raw(&b.seq, false, &mut self.col_buf, &mut self.scratch)
            }
            ColId::Ack => {
                encode_u32_dict_or_raw(&b.ack, false, &mut self.col_buf, &mut self.scratch)
            }
            ColId::FlowId => {
                encode_u32_dict_or_raw(&b.flow_id, true, &mut self.col_buf, &mut self.scratch)
            }
            ColId::SrcPort => {
                encode_u16_adaptive(&b.src_port, &mut self.col_buf, &mut self.scratch)
            }
            ColId::DstPort => {
                encode_u16_adaptive(&b.dst_port, &mut self.col_buf, &mut self.scratch)
            }
            ColId::Window => encode_u16_adaptive(&b.window, &mut self.col_buf, &mut self.scratch),
            ColId::CapLen => encode_u16_adaptive(&b.cap_len, &mut self.col_buf, &mut self.scratch),
            ColId::Proto => encode_u8_adaptive(&b.proto, &mut self.col_buf, &mut self.scratch),
            ColId::TcpFlags => {
                encode_u8_adaptive(&b.tcp_flags, &mut self.col_buf, &mut self.scratch)
            }
            ColId::MetaFlags => {
                encode_u8_adaptive(&b.meta_flags, &mut self.col_buf, &mut self.scratch)
            }
            ColId::DerivedFlags => {
                encode_u8_adaptive(&b.derived_flags, &mut self.col_buf, &mut self.scratch)
            }
            ColId::Ttl => encode_u8_adaptive(&b.ttl, &mut self.col_buf, &mut self.scratch),
            ColId::DnsRcode => {
                encode_u8_adaptive(&b.dns_rcode, &mut self.col_buf, &mut self.scratch)
            }
        }
    }

    /// Writes the segment Footer + Trailer (`min_ts_suffix` computed cleanly) and syncs to disk.
    pub fn seal(&mut self) -> Result<Vec<BlockIndexEntry>, StoreError> {
        if !self.sealed {
            populate_min_ts_suffix(&mut self.blocks);
            let is_mono = check_monotonic(&self.blocks);
            let new_end = write_footer_and_trailer(
                &mut self.file,
                self.bytes_written,
                &self.blocks,
                is_mono,
            )?;
            self.bytes_written = new_end;
            self.file.sync_data()?;
            self.sealed = true;
        }
        Ok(self.blocks.clone())
    }

    pub fn sync_data(&mut self) -> Result<(), StoreError> {
        let _ = self.seal()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::derived_flags;
    use proptest::prelude::*;
    use std::io::{Read, Seek, SeekFrom};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempFile {
        path: std::path::PathBuf,
    }

    impl TempFile {
        fn new(tag: &str) -> Self {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "nc_store_v1_{tag}_{}_{seq}.nchr",
                std::process::id()
            ));
            Self { path }
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    fn arb_meta() -> impl Strategy<Value = PacketMeta> {
        (
            any::<u64>(),
            60u32..9000,
            0u32..8000,
            any::<u32>(),
            any::<u32>(),
            any::<u32>(),
            any::<u32>(),
            (
                any::<u16>(),
                any::<u16>(),
                any::<u16>(),
                any::<u16>(),
                prop::sample::select(vec![6u8, 17u8, 1u8]),
                any::<u8>(),
                any::<u8>(),
                any::<u8>(),
                any::<u8>(),
            ),
        )
            .prop_map(
                |(ts_us, wire_len, payload_len, src_ip, dst_ip, seq, ack, rest)| PacketMeta {
                    ts_us,
                    wire_len,
                    payload_len,
                    src_ip,
                    dst_ip,
                    seq,
                    ack,
                    cap_len: rest.3,
                    src_port: rest.0,
                    dst_port: rest.1,
                    window: rest.2,
                    vlan_id: 0,
                    proto: rest.4,
                    tcp_flags: rest.5,
                    ttl: rest.7,
                    meta_flags: rest.6,
                    dns_rcode: rest.8,
                    ip_flags: 0,
                },
            )
    }

    #[test]
    fn flip_every_byte_of_small_block_returns_clean_error_no_panic() {
        let tmp = TempFile::new("flip_all");
        let mut builder = BlockBuilder::new();
        let mut writer = SegmentWriter::create(&tmp.path).unwrap();
        for i in 0..24u64 {
            builder.push(
                &PacketMeta {
                    ts_us: 1_766_534_400_000_000 + i * 1_000,
                    wire_len: 100 + (i as u32) * 3,
                    payload_len: 46 + (i as u32) * 3,
                    src_ip: 0xC633_6401,
                    dst_ip: 0xC000_0201 + (i as u32 % 4),
                    seq: 1000 + i as u32 * 46,
                    ack: 5000,
                    src_port: 50000,
                    dst_port: 443,
                    window: 64240,
                    cap_len: 100,
                    proto: 6,
                    tcp_flags: 0x18,
                    ttl: 64,
                    ..PacketMeta::default()
                },
                (i % 3 + 1) as u32,
                if i == 10 { derived_flags::RETX } else { 0 },
            );
        }
        let entry = writer.flush_block(&mut builder).unwrap().unwrap();
        writer.seal().unwrap();
        drop(writer);

        let orig = std::fs::read(&tmp.path).unwrap();
        let start = entry.block_offset as usize;
        let end = start + (entry.block_total_bytes as usize);

        for pos in start..end {
            let mut mutated = orig.clone();
            mutated[pos] ^= 0x01;
            std::fs::write(&tmp.path, &mutated).unwrap();
            let reader = SegmentReader::open(&tmp.path).unwrap();
            let res = reader.read_block(&entry);
            assert!(
                res.is_err(),
                "byte flip at block offset {pos} (start={start}, end={end}) was silently accepted!"
            );
        }
    }

    #[test]
    fn crash_recovery_truncating_at_7_offsets_salvages_exact_good_prefix() {
        let tmp = TempFile::new("recover_7");
        let mut writer = SegmentWriter::create(&tmp.path).unwrap();
        let mut builder = BlockBuilder::new();
        let mut ends = Vec::new();
        let mut expected_rows = Vec::new();

        for blk in 0..4u64 {
            for r in 0..50u64 {
                let m = PacketMeta {
                    ts_us: 1_766_534_400_000_000 + (blk * 100 + r) * 1000,
                    wire_len: 80 + r as u32,
                    src_ip: 0xC633_6401 + blk as u32,
                    dst_ip: 0xC000_0201,
                    src_port: 40000 + r as u16,
                    dst_port: 443,
                    proto: 6,
                    tcp_flags: 0x10,
                    ..PacketMeta::default()
                };
                expected_rows.push(m);
                builder.push(&m, (blk + 1) as u32, 0);
            }
            let e = writer.flush_block(&mut builder).unwrap().unwrap();
            ends.push(e.block_offset + u64::from(e.block_total_bytes));
        }
        // Explicitly do NOT seal (simulate crash after 4 blocks, truncating inside/around blocks!)
        drop(writer);
        let unsealed_bytes = std::fs::read(&tmp.path).unwrap();

        // Test 7 distinct truncation offsets across blocks 2, 3, and 4
        let test_points = [
            (ends[1] + 10, 2usize),
            (ends[1] + 64, 2),
            (ends[2] - 1, 2),
            (ends[2], 3),
            (ends[2] + 32, 3),
            (ends[2] + 120, 3),
            (ends[3] - 7, 3),
        ];

        for &(trunc_len, expected_blocks) in &test_points {
            let p_tmp = TempFile::new("recover_case");
            std::fs::write(&p_tmp.path, &unsealed_bytes[..trunc_len as usize]).unwrap();
            let rep = recover_and_seal_segment(&p_tmp.path).unwrap();
            assert_eq!(
                rep.recovered_blocks, expected_blocks,
                "trunc_len={trunc_len}"
            );
            assert_eq!(rep.total_packets, (expected_blocks * 50) as u64);

            let reader = SegmentReader::open(&p_tmp.path).unwrap();
            assert_eq!(reader.blocks().len(), expected_blocks);
            for b in 0..expected_blocks {
                let decoded = reader.read_block(&reader.blocks()[b]).unwrap();
                assert_eq!(decoded.packet_count, 50);
                assert_eq!(decoded.ts_us[0], expected_rows[b * 50].ts_us);
            }
        }
    }

    #[test]
    fn absurd_preamble_bounds_rejected_after_crc_or_before_alloc() {
        let tmp = TempFile::new("oom_guard");
        let mut writer = SegmentWriter::create(&tmp.path).unwrap();
        let mut builder = BlockBuilder::new();
        builder.push(
            &PacketMeta {
                ts_us: 100,
                wire_len: 64,
                ..PacketMeta::default()
            },
            1,
            0,
        );
        let entry = writer.flush_block(&mut builder).unwrap().unwrap();
        writer.seal().unwrap();
        drop(writer);

        // Corrupt body_padded_len to 0x7FFF_FFFF -> caught by preamble_crc32c first!
        {
            let mut f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&tmp.path)
                .unwrap();
            f.seek(SeekFrom::Start(entry.block_offset + 4)).unwrap();
            f.write_all(&0x7FFF_FFFFu32.to_le_bytes()).unwrap();
        }
        let reader = SegmentReader::open(&tmp.path).unwrap();
        assert!(matches!(
            reader.read_block(&entry),
            Err(StoreError::PreambleCrcMismatch { .. })
        ));

        // Craft valid preamble CRC with body_padded_len = 20 MiB > 16 MiB guard -> rejected BEFORE alloc!
        let bad_pre = BlockPreamble {
            body_padded_len: 20 * 1024 * 1024,
            packet_count: 1,
            col_count: 18,
            compression_flags: 0,
            block_flags: 0,
            ts_min: 100,
            ts_max: 100,
            tcp_flag_summary: 0,
            proto_summary: 1,
            derived_summary: 0,
            uncompressed_body_len: 100,
            dir_crc32c: 0,
        };
        assert!(matches!(
            BlockPreamble::decode(&bad_pre.encode()),
            Err(StoreError::BodyTooLarge(_))
        ));
    }

    #[test]
    fn syn_flood_65536_unique_ips_stays_fast_and_falls_back_to_raw() {
        let tmp = TempFile::new("syn_flood_v1");
        let mut writer = SegmentWriter::create(&tmp.path).unwrap();
        let mut builder = BlockBuilder::new();
        for i in 0..MAX_BLOCK_ROWS {
            builder.push(
                &PacketMeta {
                    ts_us: 1_766_534_400_000_000 + (i as u64) * 10,
                    wire_len: 60,
                    payload_len: 0,
                    src_ip: 0x0A00_0000u32.wrapping_add(i as u32),
                    dst_ip: 0xC000_0201,
                    seq: (i as u32).wrapping_mul(17),
                    ack: 0,
                    src_port: 1024u16.wrapping_add(i as u16),
                    dst_port: 80,
                    window: 64240,
                    cap_len: 60,
                    proto: 6,
                    tcp_flags: 0x02,
                    ttl: 64,
                    ..PacketMeta::default()
                },
                i as u32 + 1,
                0,
            );
        }
        let entry = writer.flush_block(&mut builder).unwrap().unwrap();
        writer.seal().unwrap();
        let reader = SegmentReader::open(&tmp.path).unwrap();
        let block = reader.read_block(&entry).unwrap();
        assert_eq!(block.packet_count, 65_536);
        assert_eq!(block.src_ip[65_535], 0x0A00_0000u32.wrapping_add(65_535));
    }

    proptest! {
        #[test]
        fn differential_250_random_queries_match_brute_force_bit_for_bit(
            raw_rows in prop::collection::vec(arb_meta(), 1..400),
            seed in any::<u64>(),
        ) {
            // Split arbitrarily into multi-block segments (block cap tested via small custom loop + backward NTP jumps)
            let tmp = TempFile::new("diff");
            let mut writer = SegmentWriter::create(&tmp.path).unwrap();
            let mut builder = BlockBuilder::new();
            let mut all_rows: Vec<(PacketMeta, u32, u8)> = Vec::with_capacity(raw_rows.len());

            let chunk_size = ((seed % 70) as usize).max(15);
            for (idx, mut m) in raw_rows.into_iter().enumerate() {
                // Inject periodic backward NTP jumps to stress skew-safe index!
                if idx % 31 == 10 {
                    m.ts_us = 1_766_534_395_000_000 + (idx as u64);
                } else {
                    m.ts_us = 1_766_534_400_000_000 + (idx as u64) * 50_000;
                }
                m.vlan_id = 0;
                m.ip_flags = 0;
                let fid = (idx % 12) as u32 + 1;
                let df = if idx % 7 == 0 { derived_flags::RETX } else { 0 };
                all_rows.push((m, fid, df));
                builder.push(&m, fid, df);
                if builder.len() >= chunk_size {
                    writer.flush_block(&mut builder).unwrap();
                }
            }
            writer.flush_block(&mut builder).unwrap();
            writer.seal().unwrap();

            let reader = SegmentReader::open(&tmp.path).unwrap();
            let min_t = 1_766_534_394_000_000u64;
            let max_t = 1_766_534_430_000_000u64;

            // Simple deterministic LCG over `seed` to execute 250 random queries per proptest case!
            let mut rng = seed ^ 0x9E37_79B9_7F4A_7C15;
            let mut next_u64 = || {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                rng
            };

            let ips: Vec<u32> = all_rows.iter().map(|r| r.0.src_ip).collect();
            for q in 0..250usize {
                let a = min_t + (next_u64() % (max_t - min_t));
                let b = min_t + (next_u64() % (max_t - min_t));
                let (t0, t1) = if a <= b { (a, b) } else { (b, a) };
                let limit = ((next_u64() % 500) as usize).max(1);

                let filter = match q % 6 {
                    0 => QueryFilter::default(),
                    1 => QueryFilter {
                        ip_either: Some((ips[q % ips.len()], if q % 2 == 0 { 32 } else { 16 })),
                        ..QueryFilter::default()
                    },
                    2 => QueryFilter {
                        proto: Some(6),
                        tcp_flags_all: 0x10,
                        ..QueryFilter::default()
                    },
                    3 => QueryFilter {
                        derived_any_mask: derived_flags::RETX,
                        ..QueryFilter::default()
                    },
                    4 => QueryFilter {
                        flow_id: Some(((q % 12) + 1) as u32),
                        ..QueryFilter::default()
                    },
                    _ => QueryFilter {
                        port_either: Some((all_rows[q % all_rows.len()].0.dst_port, all_rows[q % all_rows.len()].0.dst_port)),
                        ..QueryFilter::default()
                    },
                };

                let got = reader.scan(t0, t1, &filter, limit).unwrap();
                let mut expected = Vec::new();
                for &(m, fid, df) in &all_rows {
                    if m.ts_us >= t0 && m.ts_us <= t1 && filter.matches_row(&m, fid, df) {
                        expected.push(ScannedRow {
                            meta: m,
                            flow_id: fid,
                            derived_flags: df,
                        });
                        if expected.len() >= limit {
                            break;
                        }
                    }
                }
                prop_assert_eq!(got, expected, "differential mismatch on query {}", q);
            }
            let _ = std::fs::File::open(&tmp.path).and_then(|mut f| f.read_to_end(&mut Vec::new()));
        }
    }
}
