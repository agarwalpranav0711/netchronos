//! Uncompressed `.nchr` v0 columnar block store with CRC32C and positional reads.
//!
//! Format (`version = 0`, little-endian, explicitly transitional before Day 8+ codecs):
//! - Segment header (16B): `magic="NCHR"`, `version=0u16`, `flags=0u16`, `reserved=0u64`
//! - Repeated blocks:
//!   - Preamble (64B): `magic="NBLK"`, `packet_count: u32`, `ts_min: u64`, `ts_max: u64`,
//!     `max_ts_prefix: u64`, `body_len: u64`, `flags: u32`, `crc32c: u32`, `reserved: [u8; 16]`
//!   - Body (`packet_count * 33` bytes): raw LE columns in fixed order:
//!     `ts_us (u64)`, `wire_len (u32)`, `payload_len (u32)`, `src_ip (u32)`, `dst_ip (u32)`,
//!     `src_port (u16)`, `dst_port (u16)`, `proto (u8)`, `tcp_flags (u8)`, `meta_flags (u8)`,
//!     `ttl (u8)`, `dns_rcode (u8)`.

use nc_parse::PacketMeta;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

pub const FILE_MAGIC: [u8; 4] = *b"NCHR";
pub const FORMAT_VERSION_V0: u16 = 0;
pub const FILE_HEADER_LEN: usize = 16;

pub const BLOCK_MAGIC: [u8; 4] = *b"NBLK";
pub const BLOCK_PREAMBLE_LEN: usize = 64;
pub const MAX_BLOCK_ROWS: usize = 65_536;
pub const ROW_BYTES_V0: usize = 50;
pub const MAX_V0_BODY_BYTES: usize = MAX_BLOCK_ROWS * ROW_BYTES_V0;

/// Metadata index entry for one flushed `.nchr` block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockIndexEntry {
    pub ts_min: u64,
    pub ts_max: u64,
    pub max_ts_prefix: u64,
    pub file_offset: u64,
    pub block_len: u64,
    pub packet_count: u32,
}

/// Decoded SoA columns for a single `.nchr` v0 block.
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

/// Errors returned while creating, writing, or validating `.nchr` v0 segments.
#[derive(Debug)]
pub enum StoreError {
    Io(io::Error),
    Truncated(&'static str),
    InvalidFileMagic([u8; 4]),
    UnsupportedVersion(u16),
    InvalidBlockMagic([u8; 4]),
    UnsupportedBlockFlags(u32),
    InvalidPacketCount(u32),
    InvalidBodyLength { expected: u64, actual: u64 },
    CrcMismatch { expected: u32, actual: u32 },
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "store I/O error: {e}"),
            Self::Truncated(ctx) => write!(f, "truncated .nchr data while reading {ctx}"),
            Self::InvalidFileMagic(m) => write!(f, "invalid .nchr file magic: {m:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported .nchr version: {v}"),
            Self::InvalidBlockMagic(m) => write!(f, "invalid .nchr block magic: {m:02x?}"),
            Self::UnsupportedBlockFlags(fl) => write!(f, "unsupported block flags: {fl:#x}"),
            Self::InvalidPacketCount(c) => {
                write!(
                    f,
                    "invalid block packet_count {c} (must be 1..={MAX_BLOCK_ROWS})"
                )
            }
            Self::InvalidBodyLength { expected, actual } => {
                write!(f, "invalid block body_len {actual}, expected {expected}")
            }
            Self::CrcMismatch { expected, actual } => {
                write!(
                    f,
                    "CRC32C mismatch: header {expected:#010x} != actual {actual:#010x}"
                )
            }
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
    ///
    /// # Panics
    /// Panics if called when already full without flushing first.
    pub fn push(&mut self, meta: &PacketMeta, flow_id: u32, derived_flags: u8) -> bool {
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
        self.derived_flags.push(derived_flags);
        self.ttl.push(meta.ttl);
        self.dns_rcode.push(meta.dns_rcode);
        self.ts_us.len() == MAX_BLOCK_ROWS
    }

    /// Resets row lengths to zero while retaining backing column allocations.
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
    }

    fn encode_v0_body(&self, body: &mut Vec<u8>) {
        body.clear();
        body.reserve(self.ts_us.len() * ROW_BYTES_V0);
        for &v in &self.ts_us {
            body.extend_from_slice(&v.to_le_bytes());
        }
        for &v in &self.wire_len {
            body.extend_from_slice(&v.to_le_bytes());
        }
        for &v in &self.payload_len {
            body.extend_from_slice(&v.to_le_bytes());
        }
        for &v in &self.src_ip {
            body.extend_from_slice(&v.to_le_bytes());
        }
        for &v in &self.dst_ip {
            body.extend_from_slice(&v.to_le_bytes());
        }
        for &v in &self.seq {
            body.extend_from_slice(&v.to_le_bytes());
        }
        for &v in &self.ack {
            body.extend_from_slice(&v.to_le_bytes());
        }
        for &v in &self.flow_id {
            body.extend_from_slice(&v.to_le_bytes());
        }
        for &v in &self.src_port {
            body.extend_from_slice(&v.to_le_bytes());
        }
        for &v in &self.dst_port {
            body.extend_from_slice(&v.to_le_bytes());
        }
        for &v in &self.window {
            body.extend_from_slice(&v.to_le_bytes());
        }
        for &v in &self.cap_len {
            body.extend_from_slice(&v.to_le_bytes());
        }
        body.extend_from_slice(&self.proto);
        body.extend_from_slice(&self.tcp_flags);
        body.extend_from_slice(&self.meta_flags);
        body.extend_from_slice(&self.derived_flags);
        body.extend_from_slice(&self.ttl);
        body.extend_from_slice(&self.dns_rcode);
    }
}

/// Sequential writer producing an `.nchr` v0 segment file and an in-memory block index.
pub struct SegmentWriter {
    file: File,
    bytes_written: u64,
    max_ts_prefix: u64,
    blocks: Vec<BlockIndexEntry>,
    staging_body: Vec<u8>,
}

impl SegmentWriter {
    /// Creates/truncates `path` and writes the 16-byte `NCHR` v0 file header.
    pub fn create(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(path)?;
        let mut hdr = [0u8; FILE_HEADER_LEN];
        hdr[0..4].copy_from_slice(&FILE_MAGIC);
        hdr[4..6].copy_from_slice(&FORMAT_VERSION_V0.to_le_bytes());
        hdr[6..8].copy_from_slice(&0u16.to_le_bytes());
        hdr[8..16].copy_from_slice(&0u64.to_le_bytes());
        file.write_all(&hdr)?;
        Ok(Self {
            file,
            bytes_written: FILE_HEADER_LEN as u64,
            max_ts_prefix: 0,
            blocks: Vec::new(),
            staging_body: Vec::with_capacity(MAX_V0_BODY_BYTES),
        })
    }

    pub fn bytes_on_disk(&self) -> u64 {
        self.bytes_written
    }

    pub fn blocks(&self) -> &[BlockIndexEntry] {
        &self.blocks
    }

    /// Flushes `builder` as one block (no-op if `builder.is_empty()`), then clears `builder`.
    pub fn flush_block(
        &mut self,
        builder: &mut BlockBuilder,
    ) -> Result<Option<BlockIndexEntry>, StoreError> {
        if builder.is_empty() {
            return Ok(None);
        }
        let packet_count =
            u32::try_from(builder.len()).map_err(|_| StoreError::InvalidPacketCount(u32::MAX))?;
        let ts_min = builder.ts_min;
        let ts_max = builder.ts_max;
        self.max_ts_prefix = self.max_ts_prefix.max(ts_max);
        let max_ts_prefix = self.max_ts_prefix;

        builder.encode_v0_body(&mut self.staging_body);
        let body_len = self.staging_body.len() as u64;
        let crc = crc32c::crc32c(&self.staging_body);

        let mut preamble = [0u8; BLOCK_PREAMBLE_LEN];
        preamble[0..4].copy_from_slice(&BLOCK_MAGIC);
        preamble[4..8].copy_from_slice(&packet_count.to_le_bytes());
        preamble[8..16].copy_from_slice(&ts_min.to_le_bytes());
        preamble[16..24].copy_from_slice(&ts_max.to_le_bytes());
        preamble[24..32].copy_from_slice(&max_ts_prefix.to_le_bytes());
        preamble[32..40].copy_from_slice(&body_len.to_le_bytes());
        preamble[40..44].copy_from_slice(&0u32.to_le_bytes());
        preamble[44..48].copy_from_slice(&crc.to_le_bytes());

        let file_offset = self.bytes_written;
        self.file.write_all(&preamble)?;
        self.file.write_all(&self.staging_body)?;
        self.file.flush()?;

        let block_len = BLOCK_PREAMBLE_LEN as u64 + body_len;
        self.bytes_written += block_len;
        let entry = BlockIndexEntry {
            ts_min,
            ts_max,
            max_ts_prefix,
            file_offset,
            block_len,
            packet_count,
        };
        self.blocks.push(entry);
        builder.clear();
        Ok(Some(entry))
    }

    pub fn sync_data(&self) -> Result<(), StoreError> {
        self.file.sync_data()?;
        Ok(())
    }
}

/// Positional block reader over `.nchr` v0 segments (no `mmap`).
pub struct SegmentReader {
    file: File,
    file_len: u64,
}

impl SegmentReader {
    /// Opens an `.nchr` segment file and validates its 16-byte global header.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let file = File::open(path)?;
        let file_len = file.metadata()?.len();
        if file_len < FILE_HEADER_LEN as u64 {
            return Err(StoreError::Truncated("file header"));
        }
        let mut hdr = [0u8; FILE_HEADER_LEN];
        read_exact_at(&file, 0, &mut hdr)?;
        let magic: [u8; 4] = [hdr[0], hdr[1], hdr[2], hdr[3]];
        if magic != FILE_MAGIC {
            return Err(StoreError::InvalidFileMagic(magic));
        }
        let version = u16::from_le_bytes([hdr[4], hdr[5]]);
        if version != FORMAT_VERSION_V0 {
            return Err(StoreError::UnsupportedVersion(version));
        }
        Ok(Self { file, file_len })
    }

    /// Reads, validates, CRC-checks, and decodes the block referenced by `entry`.
    pub fn read_block(&self, entry: &BlockIndexEntry) -> Result<ColumnBlock, StoreError> {
        self.read_block_at(entry.file_offset)
    }

    /// Reads and validates a block starting at byte `offset` in the file.
    pub fn read_block_at(&self, offset: u64) -> Result<ColumnBlock, StoreError> {
        let preamble_end = offset
            .checked_add(BLOCK_PREAMBLE_LEN as u64)
            .ok_or(StoreError::Truncated("block preamble overflow"))?;
        if preamble_end > self.file_len {
            return Err(StoreError::Truncated("block preamble"));
        }
        let mut pre = [0u8; BLOCK_PREAMBLE_LEN];
        read_exact_at(&self.file, offset, &mut pre)?;

        let magic: [u8; 4] = [pre[0], pre[1], pre[2], pre[3]];
        if magic != BLOCK_MAGIC {
            return Err(StoreError::InvalidBlockMagic(magic));
        }
        let packet_count = u32::from_le_bytes([pre[4], pre[5], pre[6], pre[7]]);
        if packet_count == 0 || packet_count as usize > MAX_BLOCK_ROWS {
            return Err(StoreError::InvalidPacketCount(packet_count));
        }
        let ts_min = u64::from_le_bytes([
            pre[8], pre[9], pre[10], pre[11], pre[12], pre[13], pre[14], pre[15],
        ]);
        let ts_max = u64::from_le_bytes([
            pre[16], pre[17], pre[18], pre[19], pre[20], pre[21], pre[22], pre[23],
        ]);
        let body_len = u64::from_le_bytes([
            pre[32], pre[33], pre[34], pre[35], pre[36], pre[37], pre[38], pre[39],
        ]);
        let flags = u32::from_le_bytes([pre[40], pre[41], pre[42], pre[43]]);
        if flags != 0 {
            return Err(StoreError::UnsupportedBlockFlags(flags));
        }
        let expected_crc = u32::from_le_bytes([pre[44], pre[45], pre[46], pre[47]]);

        // Reject absurd lengths BEFORE allocating!
        let expected_body_len = (packet_count as u64) * (ROW_BYTES_V0 as u64);
        if body_len != expected_body_len || body_len > MAX_V0_BODY_BYTES as u64 {
            return Err(StoreError::InvalidBodyLength {
                expected: expected_body_len,
                actual: body_len,
            });
        }
        let body_end = preamble_end
            .checked_add(body_len)
            .ok_or(StoreError::Truncated("block body overflow"))?;
        if body_end > self.file_len {
            return Err(StoreError::Truncated("block body"));
        }

        let mut body = vec![0u8; body_len as usize];
        read_exact_at(&self.file, preamble_end, &mut body)?;

        let actual_crc = crc32c::crc32c(&body);
        if actual_crc != expected_crc {
            return Err(StoreError::CrcMismatch {
                expected: expected_crc,
                actual: actual_crc,
            });
        }

        decode_v0_body(&body, packet_count as usize, ts_min, ts_max)
    }
}

fn decode_v0_body(
    body: &[u8],
    count: usize,
    ts_min: u64,
    ts_max: u64,
) -> Result<ColumnBlock, StoreError> {
    let mut cur = body;
    let ts_us = take_u64_col(&mut cur, count)?;
    let wire_len = take_u32_col(&mut cur, count)?;
    let payload_len = take_u32_col(&mut cur, count)?;
    let src_ip = take_u32_col(&mut cur, count)?;
    let dst_ip = take_u32_col(&mut cur, count)?;
    let seq = take_u32_col(&mut cur, count)?;
    let ack = take_u32_col(&mut cur, count)?;
    let flow_id = take_u32_col(&mut cur, count)?;
    let src_port = take_u16_col(&mut cur, count)?;
    let dst_port = take_u16_col(&mut cur, count)?;
    let window = take_u16_col(&mut cur, count)?;
    let cap_len = take_u16_col(&mut cur, count)?;
    let proto = take_u8_col(&mut cur, count)?;
    let tcp_flags = take_u8_col(&mut cur, count)?;
    let meta_flags = take_u8_col(&mut cur, count)?;
    let derived_flags = take_u8_col(&mut cur, count)?;
    let ttl = take_u8_col(&mut cur, count)?;
    let dns_rcode = take_u8_col(&mut cur, count)?;

    Ok(ColumnBlock {
        ts_min,
        ts_max,
        packet_count: count as u32,
        ts_us,
        wire_len,
        payload_len,
        src_ip,
        dst_ip,
        seq,
        ack,
        flow_id,
        src_port,
        dst_port,
        window,
        cap_len,
        proto,
        tcp_flags,
        meta_flags,
        derived_flags,
        ttl,
        dns_rcode,
    })
}

fn take_slice<'a>(cur: &mut &'a [u8], len: usize) -> Result<&'a [u8], StoreError> {
    let (head, tail) = cur
        .split_at_checked(len)
        .ok_or(StoreError::Truncated("column payload"))?;
    *cur = tail;
    Ok(head)
}

fn take_u64_col(cur: &mut &[u8], count: usize) -> Result<Vec<u64>, StoreError> {
    let slice = take_slice(cur, count * 8)?;
    let mut out = Vec::with_capacity(count);
    for chunk in slice.chunks_exact(8) {
        out.push(u64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]));
    }
    Ok(out)
}

fn take_u32_col(cur: &mut &[u8], count: usize) -> Result<Vec<u32>, StoreError> {
    let slice = take_slice(cur, count * 4)?;
    let mut out = Vec::with_capacity(count);
    for chunk in slice.chunks_exact(4) {
        out.push(u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
    }
    Ok(out)
}

fn take_u16_col(cur: &mut &[u8], count: usize) -> Result<Vec<u16>, StoreError> {
    let slice = take_slice(cur, count * 2)?;
    let mut out = Vec::with_capacity(count);
    for chunk in slice.chunks_exact(2) {
        out.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    Ok(out)
}

fn take_u8_col(cur: &mut &[u8], count: usize) -> Result<Vec<u8>, StoreError> {
    Ok(take_slice(cur, count)?.to_vec())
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

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempFile {
        path: std::path::PathBuf,
    }

    impl TempFile {
        fn new(tag: &str) -> Self {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir();
            let path = dir.join(format!("nc_store_{tag}_{}_{seq}.nchr", std::process::id()));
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
            any::<u32>(),
            any::<u32>(),
            any::<u32>(),
            any::<u32>(),
            (
                any::<u16>(),
                any::<u16>(),
                any::<u8>(),
                any::<u8>(),
                any::<u8>(),
                any::<u8>(),
                any::<u8>(),
            ),
        )
            .prop_map(
                |(
                    ts_us,
                    wire_len,
                    payload_len,
                    src_ip,
                    dst_ip,
                    (sp, dp, proto, tcp_flags, mf, ttl, rcode),
                )| {
                    PacketMeta {
                        ts_us,
                        wire_len,
                        payload_len,
                        src_ip,
                        dst_ip,
                        seq: 0,
                        ack: 0,
                        cap_len: 0,
                        src_port: sp,
                        dst_port: dp,
                        window: 0,
                        vlan_id: 0,
                        proto,
                        tcp_flags,
                        ttl,
                        meta_flags: mf,
                        dns_rcode: rcode,
                        ip_flags: 0,
                    }
                },
            )
    }

    fn assert_block_matches(block: &ColumnBlock, slice: &[PacketMeta]) {
        assert_eq!(block.packet_count as usize, slice.len());
        for (i, m) in slice.iter().enumerate() {
            assert_eq!(block.ts_us[i], m.ts_us);
            assert_eq!(block.wire_len[i], m.wire_len);
            assert_eq!(block.payload_len[i], m.payload_len);
            assert_eq!(block.src_ip[i], m.src_ip);
            assert_eq!(block.dst_ip[i], m.dst_ip);
            assert_eq!(block.seq[i], m.seq);
            assert_eq!(block.ack[i], m.ack);
            assert_eq!(block.src_port[i], m.src_port);
            assert_eq!(block.dst_port[i], m.dst_port);
            assert_eq!(block.window[i], m.window);
            assert_eq!(block.cap_len[i], m.cap_len);
            assert_eq!(block.proto[i], m.proto);
            assert_eq!(block.tcp_flags[i], m.tcp_flags);
            assert_eq!(block.meta_flags[i], m.meta_flags);
            assert_eq!(block.ttl[i], m.ttl);
            assert_eq!(block.dns_rcode[i], m.dns_rcode);
        }
    }

    proptest! {
        #[test]
        fn round_trips_random_packet_meta_rows(rows in prop::collection::vec(arb_meta(), 1..600)) {
            let tmp = TempFile::new("prop");
            let mut builder = BlockBuilder::new();
            let mut writer = SegmentWriter::create(&tmp.path).unwrap();
            for (idx, m) in rows.iter().enumerate() {
                if builder.push(m, (idx + 1) as u32, (idx & 0x7F) as u8) {
                    writer.flush_block(&mut builder).unwrap();
                }
            }
            writer.flush_block(&mut builder).unwrap();
            let entries = writer.blocks().to_vec();
            let reader = SegmentReader::open(&tmp.path).unwrap();
            prop_assert_eq!(entries.len(), 1);
            let block = reader.read_block(&entries[0]).unwrap();
            assert_block_matches(&block, &rows);
            for idx in 0..rows.len() {
                prop_assert_eq!(block.flow_id[idx], (idx + 1) as u32);
                prop_assert_eq!(block.derived_flags[idx], (idx & 0x7F) as u8);
            }
        }
    }

    #[test]
    fn rolls_over_at_65536_rows_across_multiple_blocks() {
        let tmp = TempFile::new("multiblock");
        let mut builder = BlockBuilder::new();
        let mut writer = SegmentWriter::create(&tmp.path).unwrap();
        let mut rows = Vec::with_capacity(MAX_BLOCK_ROWS + 5);

        for i in 0..(MAX_BLOCK_ROWS + 5) {
            let m = PacketMeta {
                ts_us: 1_766_534_400_000_000 + i as u64,
                wire_len: 64 + (i % 1400) as u32,
                payload_len: (i % 1400) as u32,
                src_ip: 0xC000_0201,
                dst_ip: 0xC633_6401 + (i % 100) as u32,
                src_port: 10000 + (i % 50000) as u16,
                dst_port: 443,
                proto: 6,
                tcp_flags: 0x10,
                meta_flags: 0,
                ttl: 64,
                dns_rcode: 0,
                ..PacketMeta::default()
            };
            rows.push(m);
            if builder.push(&m, (i + 1) as u32, 0) {
                writer.flush_block(&mut builder).unwrap();
            }
        }
        writer.flush_block(&mut builder).unwrap();

        let entries = writer.blocks().to_vec();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].packet_count, 65_536);
        assert_eq!(entries[1].packet_count, 5);

        let reader = SegmentReader::open(&tmp.path).unwrap();
        let b0 = reader.read_block(&entries[0]).unwrap();
        let b1 = reader.read_block(&entries[1]).unwrap();
        assert_block_matches(&b0, &rows[..MAX_BLOCK_ROWS]);
        assert_block_matches(&b1, &rows[MAX_BLOCK_ROWS..]);
    }

    #[test]
    fn bit_flip_in_body_causes_crc_error_without_panic() {
        let tmp = TempFile::new("crc_flip");
        let mut builder = BlockBuilder::new();
        let mut writer = SegmentWriter::create(&tmp.path).unwrap();
        for i in 0..16 {
            builder.push(
                &PacketMeta {
                    ts_us: 1_000 + i,
                    wire_len: 100,
                    ..PacketMeta::default()
                },
                1,
                0,
            );
        }
        let entry = writer.flush_block(&mut builder).unwrap().unwrap();
        drop(writer);

        let mut data = Vec::new();
        File::open(&tmp.path)
            .unwrap()
            .read_to_end(&mut data)
            .unwrap();
        let target = entry.file_offset as usize + BLOCK_PREAMBLE_LEN + 7;
        data[target] ^= 0x01;
        let mut f = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&tmp.path)
            .unwrap();
        f.write_all(&data).unwrap();

        let reader = SegmentReader::open(&tmp.path).unwrap();
        assert!(matches!(
            reader.read_block(&entry),
            Err(StoreError::CrcMismatch { .. })
        ));
    }

    #[test]
    fn truncated_file_returns_clean_error() {
        let tmp = TempFile::new("truncated");
        let mut builder = BlockBuilder::new();
        let mut writer = SegmentWriter::create(&tmp.path).unwrap();
        for i in 0..32 {
            builder.push(
                &PacketMeta {
                    ts_us: 10_000 + i,
                    wire_len: 80,
                    ..PacketMeta::default()
                },
                1,
                0,
            );
        }
        let entry = writer.flush_block(&mut builder).unwrap().unwrap();
        drop(writer);

        let full_len = std::fs::metadata(&tmp.path).unwrap().len();
        {
            let f = OpenOptions::new().write(true).open(&tmp.path).unwrap();
            f.set_len(full_len - 10).unwrap();
        }
        let reader = SegmentReader::open(&tmp.path).unwrap();
        assert!(matches!(
            reader.read_block(&entry),
            Err(StoreError::Truncated(_))
        ));

        {
            let f = OpenOptions::new().write(true).open(&tmp.path).unwrap();
            f.set_len(8).unwrap();
        }
        assert!(matches!(
            SegmentReader::open(&tmp.path),
            Err(StoreError::Truncated(_))
        ));
    }

    #[test]
    fn rejects_absurd_packet_count_and_body_len_before_allocating() {
        let tmp = TempFile::new("absurd");
        let mut builder = BlockBuilder::new();
        let mut writer = SegmentWriter::create(&tmp.path).unwrap();
        builder.push(
            &PacketMeta {
                ts_us: 1,
                wire_len: 64,
                ..PacketMeta::default()
            },
            1,
            0,
        );
        let entry = writer.flush_block(&mut builder).unwrap().unwrap();
        drop(writer);

        // Case 1: packet_count = 65_537
        {
            let mut f = OpenOptions::new().write(true).open(&tmp.path).unwrap();
            f.seek(SeekFrom::Start(entry.file_offset + 4)).unwrap();
            f.write_all(&65_537u32.to_le_bytes()).unwrap();
        }
        let reader = SegmentReader::open(&tmp.path).unwrap();
        assert!(matches!(
            reader.read_block(&entry),
            Err(StoreError::InvalidPacketCount(65_537))
        ));

        // Case 2: packet_count = 1, absurd body_len = u64::MAX
        {
            let mut f = OpenOptions::new().write(true).open(&tmp.path).unwrap();
            f.seek(SeekFrom::Start(entry.file_offset + 4)).unwrap();
            f.write_all(&1u32.to_le_bytes()).unwrap();
            f.seek(SeekFrom::Start(entry.file_offset + 32)).unwrap();
            f.write_all(&u64::MAX.to_le_bytes()).unwrap();
        }
        let reader = SegmentReader::open(&tmp.path).unwrap();
        assert!(matches!(
            reader.read_block(&entry),
            Err(StoreError::InvalidBodyLength { .. })
        ));
    }
}
