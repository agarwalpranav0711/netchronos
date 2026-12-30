//! Binary layout constants, 3-stage CRC32C preambles/directories, and safety bounds for `.nchr` v1.
//!
//! All multi-byte integers are little-endian. File headers, block preambles, column
//! payloads, footers, and trailers are 8-byte aligned.

use crate::store::codec::{CodecError, ColEncoding, CompressionCodec};
use std::fmt;
use std::io;

pub const FILE_MAGIC: [u8; 4] = *b"NCHR";
pub const FORMAT_VERSION_V1: u16 = 1;
pub const SCHEMA_VERSION_V1: u16 = 1;
pub const FILE_HEADER_LEN: usize = 64;

pub const BLOCK_MAGIC: [u8; 4] = *b"NBLK";
pub const BLOCK_PREAMBLE_LEN: usize = 64;
pub const COL_DIR_ENTRY_LEN: usize = 24;

pub const FOOTER_MAGIC: [u8; 4] = *b"FOOT";
pub const FOOTER_HEADER_LEN: usize = 48;
pub const FOOTER_ENTRY_LEN: usize = 56;
pub const FOOTER_TAIL_LEN: usize = 8;

pub const TRAILER_MAGIC: [u8; 4] = *b"NHCE";
pub const TRAILER_LEN: usize = 32;

pub const FLAG_IP_ANONYMIZED: u32 = 1 << 0;

pub const MAX_BLOCK_ROWS: usize = 65_536;
pub const MAX_COL_COUNT: usize = 64;
pub const MAX_BLOCK_BODY_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_BLOCK_LOG2: u16 = 16;

pub const BLOCK_FLAG_TS_MONO: u8 = 1 << 0;
pub const BLOCK_FLAG_HAS_RETX: u8 = 1 << 1;
pub const BLOCK_FLAG_HAS_FRAG: u8 = 1 << 2;
pub const BLOCK_FLAG_HAS_DNS: u8 = 1 << 3;

#[inline]
pub const fn align8(n: usize) -> usize {
    (n + 7) & !7
}

#[inline]
pub const fn align8_u64(n: u64) -> u64 {
    (n + 7) & !7
}

/// Logical columns in `.nchr` v1 (`col_id` 0..17).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum ColId {
    TsUs = 0,
    WireLen = 1,
    PayloadLen = 2,
    SrcIp = 3,
    DstIp = 4,
    Seq = 5,
    Ack = 6,
    FlowId = 7,
    SrcPort = 8,
    DstPort = 9,
    Window = 10,
    CapLen = 11,
    Proto = 12,
    TcpFlags = 13,
    MetaFlags = 14,
    DerivedFlags = 15,
    Ttl = 16,
    DnsRcode = 17,
}

impl ColId {
    pub const COUNT: usize = 18;
    pub const ALL: [ColId; Self::COUNT] = [
        Self::TsUs,
        Self::WireLen,
        Self::PayloadLen,
        Self::SrcIp,
        Self::DstIp,
        Self::Seq,
        Self::Ack,
        Self::FlowId,
        Self::SrcPort,
        Self::DstPort,
        Self::Window,
        Self::CapLen,
        Self::Proto,
        Self::TcpFlags,
        Self::MetaFlags,
        Self::DerivedFlags,
        Self::Ttl,
        Self::DnsRcode,
    ];

    pub fn from_u16(v: u16) -> Option<Self> {
        match v {
            0 => Some(Self::TsUs),
            1 => Some(Self::WireLen),
            2 => Some(Self::PayloadLen),
            3 => Some(Self::SrcIp),
            4 => Some(Self::DstIp),
            5 => Some(Self::Seq),
            6 => Some(Self::Ack),
            7 => Some(Self::FlowId),
            8 => Some(Self::SrcPort),
            9 => Some(Self::DstPort),
            10 => Some(Self::Window),
            11 => Some(Self::CapLen),
            12 => Some(Self::Proto),
            13 => Some(Self::TcpFlags),
            14 => Some(Self::MetaFlags),
            15 => Some(Self::DerivedFlags),
            16 => Some(Self::Ttl),
            17 => Some(Self::DnsRcode),
            _ => None,
        }
    }
}

/// Errors returned while creating, reading, validating, or recovering `.nchr` v1 segments.
#[derive(Debug)]
pub enum StoreError {
    Io(io::Error),
    Truncated(&'static str),
    InvalidFileMagic([u8; 4]),
    HeaderCrcMismatch {
        expected: u32,
        actual: u32,
    },
    UnsupportedVersion(u16),
    InvalidBlockMagic([u8; 4]),
    PreambleCrcMismatch {
        expected: u32,
        actual: u32,
    },
    DirectoryCrcMismatch {
        expected: u32,
        actual: u32,
    },
    ColumnCrcMismatch {
        col_id: u16,
        expected: u32,
        actual: u32,
    },
    FooterCrcMismatch {
        expected: u32,
        actual: u32,
    },
    TrailerCrcMismatch {
        expected: u32,
        actual: u32,
    },
    CorruptLayout(&'static str),
    InvalidPacketCount(u32),
    InvalidColCount(u16),
    BodyTooLarge(u32),
    MissingColumn(ColId),
    Codec {
        col_id: u16,
        err: CodecError,
    },
    Cancelled,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "store I/O error: {e}"),
            Self::Truncated(ctx) => write!(f, "truncated .nchr data while reading {ctx}"),
            Self::InvalidFileMagic(m) => write!(f, "invalid .nchr file magic: {m:02x?}"),
            Self::HeaderCrcMismatch { expected, actual } => {
                write!(
                    f,
                    "header CRC32C mismatch: {expected:#010x} != {actual:#010x}"
                )
            }
            Self::UnsupportedVersion(v) => write!(f, "unsupported .nchr version: {v}"),
            Self::InvalidBlockMagic(m) => write!(f, "invalid block magic: {m:02x?}"),
            Self::PreambleCrcMismatch { expected, actual } => {
                write!(
                    f,
                    "preamble CRC32C mismatch: {expected:#010x} != {actual:#010x}"
                )
            }
            Self::DirectoryCrcMismatch { expected, actual } => {
                write!(
                    f,
                    "directory CRC32C mismatch: {expected:#010x} != {actual:#010x}"
                )
            }
            Self::ColumnCrcMismatch {
                col_id,
                expected,
                actual,
            } => write!(
                f,
                "column {col_id} CRC32C mismatch: {expected:#010x} != {actual:#010x}"
            ),
            Self::FooterCrcMismatch { expected, actual } => {
                write!(
                    f,
                    "footer CRC32C mismatch: {expected:#010x} != {actual:#010x}"
                )
            }
            Self::TrailerCrcMismatch { expected, actual } => {
                write!(
                    f,
                    "trailer CRC32C mismatch: {expected:#010x} != {actual:#010x}"
                )
            }
            Self::CorruptLayout(msg) => write!(f, "corrupt .nchr block layout: {msg}"),
            Self::InvalidPacketCount(c) => {
                write!(
                    f,
                    "invalid block packet_count {c} (must be 1..={MAX_BLOCK_ROWS})"
                )
            }
            Self::InvalidColCount(c) => {
                write!(
                    f,
                    "invalid block col_count {c} (must be 1..={MAX_COL_COUNT})"
                )
            }
            Self::BodyTooLarge(n) => {
                write!(
                    f,
                    "block body length {n} exceeds guard {MAX_BLOCK_BODY_BYTES}"
                )
            }
            Self::MissingColumn(id) => write!(f, "missing required column {id:?}"),
            Self::Codec { col_id, err } => write!(f, "column {col_id} codec error: {err}"),
            Self::Cancelled => write!(f, "query cancelled"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<io::Error> for StoreError {
    fn from(err: io::Error) -> Self {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            Self::Truncated("unexpected EOF")
        } else {
            Self::Io(err)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileHeader {
    pub segment_id: u64,
    pub created_unix_us: u64,
    pub file_flags: u32,
}

impl FileHeader {
    pub fn encode(&self) -> [u8; FILE_HEADER_LEN] {
        let mut buf = [0u8; FILE_HEADER_LEN];
        buf[0..4].copy_from_slice(&FILE_MAGIC);
        buf[4..6].copy_from_slice(&FORMAT_VERSION_V1.to_le_bytes());
        buf[6..8].copy_from_slice(&(FILE_HEADER_LEN as u16).to_le_bytes());
        buf[8..16].copy_from_slice(&self.segment_id.to_le_bytes());
        buf[16..24].copy_from_slice(&self.created_unix_us.to_le_bytes());
        buf[24..28].copy_from_slice(&self.file_flags.to_le_bytes());
        buf[28..30].copy_from_slice(&SCHEMA_VERSION_V1.to_le_bytes());
        buf[30..32].copy_from_slice(&MAX_BLOCK_LOG2.to_le_bytes());
        let crc = crc32c::crc32c(&buf[0..60]);
        buf[60..64].copy_from_slice(&crc.to_le_bytes());
        buf
    }

    pub fn decode(buf: &[u8; FILE_HEADER_LEN]) -> Result<Self, StoreError> {
        let magic: [u8; 4] = [buf[0], buf[1], buf[2], buf[3]];
        if magic != FILE_MAGIC {
            return Err(StoreError::InvalidFileMagic(magic));
        }
        let version = u16::from_le_bytes([buf[4], buf[5]]);
        if version != FORMAT_VERSION_V1 {
            return Err(StoreError::UnsupportedVersion(version));
        }
        let hdr_size = u16::from_le_bytes([buf[6], buf[7]]);
        if hdr_size as usize != FILE_HEADER_LEN {
            return Err(StoreError::CorruptLayout("unexpected header_size"));
        }
        let expected_crc = u32::from_le_bytes([buf[60], buf[61], buf[62], buf[63]]);
        let actual_crc = crc32c::crc32c(&buf[0..60]);
        if actual_crc != expected_crc {
            return Err(StoreError::HeaderCrcMismatch {
                expected: expected_crc,
                actual: actual_crc,
            });
        }
        if buf[32..60].iter().any(|&b| b != 0) {
            return Err(StoreError::CorruptLayout("non-zero header reserved bytes"));
        }
        Ok(Self {
            segment_id: u64::from_le_bytes([
                buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
            ]),
            created_unix_us: u64::from_le_bytes([
                buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
            ]),
            file_flags: u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockPreamble {
    pub body_padded_len: u32,
    pub packet_count: u32,
    pub col_count: u16,
    pub compression_flags: u8,
    pub block_flags: u8,
    pub ts_min: u64,
    pub ts_max: u64,
    pub tcp_flag_summary: u16,
    pub proto_summary: u16,
    pub derived_summary: u8,
    pub uncompressed_body_len: u32,
    pub dir_crc32c: u32,
}

impl BlockPreamble {
    pub fn encode(&self) -> [u8; BLOCK_PREAMBLE_LEN] {
        let mut buf = [0u8; BLOCK_PREAMBLE_LEN];
        buf[0..4].copy_from_slice(&BLOCK_MAGIC);
        buf[4..8].copy_from_slice(&self.body_padded_len.to_le_bytes());
        buf[8..12].copy_from_slice(&self.packet_count.to_le_bytes());
        buf[12..14].copy_from_slice(&self.col_count.to_le_bytes());
        buf[14] = self.compression_flags;
        buf[15] = self.block_flags;
        buf[16..24].copy_from_slice(&self.ts_min.to_le_bytes());
        buf[24..32].copy_from_slice(&self.ts_max.to_le_bytes());
        buf[32..34].copy_from_slice(&self.tcp_flag_summary.to_le_bytes());
        buf[34..36].copy_from_slice(&self.proto_summary.to_le_bytes());
        buf[36] = self.derived_summary;
        buf[40..44].copy_from_slice(&self.uncompressed_body_len.to_le_bytes());
        buf[56..60].copy_from_slice(&self.dir_crc32c.to_le_bytes());
        let crc = crc32c::crc32c(&buf[0..60]);
        buf[60..64].copy_from_slice(&crc.to_le_bytes());
        buf
    }

    /// Validates preamble CRC32C and enforces all hard allocation bounds BEFORE any allocation.
    pub fn decode(buf: &[u8; BLOCK_PREAMBLE_LEN]) -> Result<Self, StoreError> {
        let magic: [u8; 4] = [buf[0], buf[1], buf[2], buf[3]];
        if magic != BLOCK_MAGIC {
            return Err(StoreError::InvalidBlockMagic(magic));
        }
        let expected_crc = u32::from_le_bytes([buf[60], buf[61], buf[62], buf[63]]);
        let actual_crc = crc32c::crc32c(&buf[0..60]);
        if actual_crc != expected_crc {
            return Err(StoreError::PreambleCrcMismatch {
                expected: expected_crc,
                actual: actual_crc,
            });
        }
        if buf[37..40].iter().any(|&b| b != 0) || buf[44..56].iter().any(|&b| b != 0) {
            return Err(StoreError::CorruptLayout(
                "non-zero preamble reserved bytes",
            ));
        }
        let body_padded_len = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let packet_count = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let col_count = u16::from_le_bytes([buf[12], buf[13]]);

        if packet_count == 0 || packet_count as usize > MAX_BLOCK_ROWS {
            return Err(StoreError::InvalidPacketCount(packet_count));
        }
        if col_count == 0 || col_count as usize > MAX_COL_COUNT {
            return Err(StoreError::InvalidColCount(col_count));
        }
        if body_padded_len as usize > MAX_BLOCK_BODY_BYTES {
            return Err(StoreError::BodyTooLarge(body_padded_len));
        }
        let dir_bytes = usize::from(col_count) * COL_DIR_ENTRY_LEN;
        if (body_padded_len as usize) < dir_bytes || !body_padded_len.is_multiple_of(8) {
            return Err(StoreError::CorruptLayout(
                "body_padded_len below directory or unaligned",
            ));
        }

        Ok(Self {
            body_padded_len,
            packet_count,
            col_count,
            compression_flags: buf[14],
            block_flags: buf[15],
            ts_min: u64::from_le_bytes([
                buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
            ]),
            ts_max: u64::from_le_bytes([
                buf[24], buf[25], buf[26], buf[27], buf[28], buf[29], buf[30], buf[31],
            ]),
            tcp_flag_summary: u16::from_le_bytes([buf[32], buf[33]]),
            proto_summary: u16::from_le_bytes([buf[34], buf[35]]),
            derived_summary: buf[36],
            uncompressed_body_len: u32::from_le_bytes([buf[40], buf[41], buf[42], buf[43]]),
            dir_crc32c: u32::from_le_bytes([buf[56], buf[57], buf[58], buf[59]]),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ColumnDirEntry {
    pub col_id: u16,
    pub encoding: ColEncoding,
    pub codec: CompressionCodec,
    pub offset_in_block: u32,
    pub compressed_len: u32,
    pub uncompressed_len: u32,
    pub col_crc32c: u32,
}

impl ColumnDirEntry {
    pub fn encode(&self) -> [u8; COL_DIR_ENTRY_LEN] {
        let mut buf = [0u8; COL_DIR_ENTRY_LEN];
        buf[0..2].copy_from_slice(&self.col_id.to_le_bytes());
        buf[2] = self.encoding as u8;
        buf[3] = self.codec as u8;
        buf[4..8].copy_from_slice(&self.offset_in_block.to_le_bytes());
        buf[8..12].copy_from_slice(&self.compressed_len.to_le_bytes());
        buf[12..16].copy_from_slice(&self.uncompressed_len.to_le_bytes());
        buf[16..20].copy_from_slice(&self.col_crc32c.to_le_bytes());
        buf
    }

    pub fn decode_all(dir_bytes: &[u8], preamble: &BlockPreamble) -> Result<Vec<Self>, StoreError> {
        let actual_crc = crc32c::crc32c(dir_bytes);
        if actual_crc != preamble.dir_crc32c {
            return Err(StoreError::DirectoryCrcMismatch {
                expected: preamble.dir_crc32c,
                actual: actual_crc,
            });
        }
        let expected_len = usize::from(preamble.col_count) * COL_DIR_ENTRY_LEN;
        if dir_bytes.len() != expected_len {
            return Err(StoreError::Truncated("column directory"));
        }

        let block_total_len = (BLOCK_PREAMBLE_LEN as u32)
            .checked_add(preamble.body_padded_len)
            .ok_or(StoreError::BodyTooLarge(preamble.body_padded_len))?;
        let min_payload_off = align8(BLOCK_PREAMBLE_LEN + expected_len) as u32;
        let mut prev_end = min_payload_off;
        let mut out = Vec::with_capacity(usize::from(preamble.col_count));

        for chunk in dir_bytes.as_chunks::<COL_DIR_ENTRY_LEN>().0 {
            if chunk[20..24].iter().any(|&b| b != 0) {
                return Err(StoreError::CorruptLayout(
                    "non-zero dir entry reserved bytes",
                ));
            }
            let col_id = u16::from_le_bytes([chunk[0], chunk[1]]);
            let encoding = ColEncoding::from_u8(chunk[2])
                .ok_or(StoreError::CorruptLayout("unknown column encoding"))?;
            let codec = CompressionCodec::from_u8(chunk[3])
                .ok_or(StoreError::CorruptLayout("unknown compression codec"))?;
            let offset_in_block = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
            let compressed_len = u32::from_le_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]);
            let uncompressed_len = u32::from_le_bytes([chunk[12], chunk[13], chunk[14], chunk[15]]);
            let col_crc32c = u32::from_le_bytes([chunk[16], chunk[17], chunk[18], chunk[19]]);

            // Hard offset/size guards BEFORE any chunk allocation:
            if !offset_in_block.is_multiple_of(8) || offset_in_block < prev_end {
                return Err(StoreError::CorruptLayout(
                    "column offset unaligned or non-monotonic",
                ));
            }
            let end = offset_in_block
                .checked_add(compressed_len)
                .ok_or(StoreError::CorruptLayout("column end overflow"))?;
            if end > block_total_len {
                return Err(StoreError::CorruptLayout("column exceeds block boundary"));
            }
            if (uncompressed_len as usize) > MAX_BLOCK_BODY_BYTES {
                return Err(StoreError::BodyTooLarge(uncompressed_len));
            }
            prev_end = align8(end as usize) as u32;

            out.push(Self {
                col_id,
                encoding,
                codec,
                offset_in_block,
                compressed_len,
                uncompressed_len,
                col_crc32c,
            });
        }
        Ok(out)
    }
}

/// Sparse block index entry stored in segment footers and memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockIndexEntry {
    pub block_offset: u64,
    pub block_total_bytes: u32,
    pub packet_count: u32,
    pub ts_min: u64,
    pub ts_max: u64,
    pub max_ts_prefix: u64,
    pub min_ts_suffix: u64,
    pub tcp_flag_summary: u16,
    pub proto_summary: u16,
    pub derived_summary: u8,
    pub block_flags: u8,
}

impl BlockIndexEntry {
    pub fn encode(&self) -> [u8; FOOTER_ENTRY_LEN] {
        let mut buf = [0u8; FOOTER_ENTRY_LEN];
        buf[0..8].copy_from_slice(&self.block_offset.to_le_bytes());
        buf[8..12].copy_from_slice(&self.block_total_bytes.to_le_bytes());
        buf[12..16].copy_from_slice(&self.packet_count.to_le_bytes());
        buf[16..24].copy_from_slice(&self.ts_min.to_le_bytes());
        buf[24..32].copy_from_slice(&self.ts_max.to_le_bytes());
        buf[32..40].copy_from_slice(&self.max_ts_prefix.to_le_bytes());
        buf[40..48].copy_from_slice(&self.min_ts_suffix.to_le_bytes());
        buf[48..50].copy_from_slice(&self.tcp_flag_summary.to_le_bytes());
        buf[50..52].copy_from_slice(&self.proto_summary.to_le_bytes());
        buf[52] = self.derived_summary;
        buf[53] = self.block_flags;
        buf
    }

    pub fn decode(buf: &[u8]) -> Result<Self, StoreError> {
        if buf.len() != FOOTER_ENTRY_LEN {
            return Err(StoreError::Truncated("footer index entry"));
        }
        if buf[54..56].iter().any(|&b| b != 0) {
            return Err(StoreError::CorruptLayout(
                "non-zero footer entry reserved bytes",
            ));
        }
        let packet_count = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
        if packet_count == 0 || packet_count as usize > MAX_BLOCK_ROWS {
            return Err(StoreError::InvalidPacketCount(packet_count));
        }
        Ok(Self {
            block_offset: u64::from_le_bytes([
                buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
            ]),
            block_total_bytes: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            packet_count,
            ts_min: u64::from_le_bytes([
                buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
            ]),
            ts_max: u64::from_le_bytes([
                buf[24], buf[25], buf[26], buf[27], buf[28], buf[29], buf[30], buf[31],
            ]),
            max_ts_prefix: u64::from_le_bytes([
                buf[32], buf[33], buf[34], buf[35], buf[36], buf[37], buf[38], buf[39],
            ]),
            min_ts_suffix: u64::from_le_bytes([
                buf[40], buf[41], buf[42], buf[43], buf[44], buf[45], buf[46], buf[47],
            ]),
            tcp_flag_summary: u16::from_le_bytes([buf[48], buf[49]]),
            proto_summary: u16::from_le_bytes([buf[50], buf[51]]),
            derived_summary: buf[52],
            block_flags: buf[53],
        })
    }
}
