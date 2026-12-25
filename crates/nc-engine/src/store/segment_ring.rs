//! Multi-segment rotation (`max_segment_bytes` / `max_segment_age_us`) and bounded retention (`ADR-LEG-01`).

use crate::store::{
    BlockBuilder, BlockIndexEntry, MultiSegmentReader, SegmentReader, SegmentWriter, StoreError,
    WriteOptions,
};
use nc_parse::PacketMeta;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const DEFAULT_MAX_SEGMENT_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB
pub const DEFAULT_MAX_SEGMENT_AGE_US: u64 = 10 * 60 * 1_000_000; // 10 min
pub const DEFAULT_MAX_DISK_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB
pub const DEFAULT_MAX_AGE_SECS: u64 = 24 * 60 * 60; // 24 h

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RotationConfig {
    pub max_segment_bytes: u64,
    pub max_segment_age_us: u64,
    pub max_disk_bytes: u64,
    pub max_age_secs: u64,
    pub write_options: WriteOptions,
}

impl Default for RotationConfig {
    fn default() -> Self {
        Self {
            max_segment_bytes: DEFAULT_MAX_SEGMENT_BYTES,
            max_segment_age_us: DEFAULT_MAX_SEGMENT_AGE_US,
            max_disk_bytes: DEFAULT_MAX_DISK_BYTES,
            max_age_secs: DEFAULT_MAX_AGE_SECS,
            write_options: WriteOptions::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SealedSegmentInfo {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub ts_min: u64,
    pub ts_max: u64,
    pub reader: Arc<SegmentReader>,
}

/// Manages rotating `.nchr` v1 segments and bounded FIFO disk retention.
pub struct MultiSegmentWriter {
    dir: PathBuf,
    stem: String,
    cfg: RotationConfig,
    next_seq: u64,
    active_writer: Option<(PathBuf, SegmentWriter)>,
    active_ts_min: Option<u64>,
    active_ts_max: Option<u64>,
    builder: BlockBuilder,
    sealed: VecDeque<SealedSegmentInfo>,
    retention_deleted_segments: u64,
    deferred_unlink: Vec<PathBuf>,
}

impl MultiSegmentWriter {
    pub fn new(
        dir: impl AsRef<Path>,
        stem: impl Into<String>,
        cfg: RotationConfig,
    ) -> Result<Self, StoreError> {
        let dir = dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir)?;
        let stem = stem.into();
        let mut mgr = Self {
            dir,
            stem,
            cfg,
            next_seq: 1,
            active_writer: None,
            active_ts_min: None,
            active_ts_max: None,
            builder: BlockBuilder::new(),
            sealed: VecDeque::new(),
            retention_deleted_segments: 0,
            deferred_unlink: Vec::new(),
        };
        mgr.open_next_segment()?;
        Ok(mgr)
    }

    pub fn retention_deleted_segments(&self) -> u64 {
        self.retention_deleted_segments
    }

    pub fn sealed_segments(&self) -> &VecDeque<SealedSegmentInfo> {
        &self.sealed
    }

    pub fn active_row_count(&self) -> usize {
        self.builder.len()
    }

    pub fn has_pending_data(&self) -> bool {
        !self.builder.is_empty()
            || self
                .active_writer
                .as_ref()
                .is_some_and(|(_, w)| !w.blocks().is_empty())
    }

    pub fn current_multi_reader(&self) -> MultiSegmentReader {
        MultiSegmentReader::new(self.sealed.iter().map(|s| Arc::clone(&s.reader)).collect())
    }

    pub fn all_blocks(&self) -> Vec<BlockIndexEntry> {
        let mut out = Vec::new();
        for seg in &self.sealed {
            out.extend_from_slice(seg.reader.blocks());
        }
        out
    }

    pub fn total_disk_bytes(&self) -> u64 {
        let sealed_sum: u64 = self.sealed.iter().map(|s| s.size_bytes).sum();
        let active_sum = self
            .active_writer
            .as_ref()
            .map_or(0, |(_, w)| w.bytes_on_disk());
        sealed_sum.saturating_add(active_sum)
    }

    fn seg_path(&self, seq: u64) -> PathBuf {
        self.dir.join(format!("{}_{seq:06}.nchr", self.stem))
    }

    fn open_next_segment(&mut self) -> Result<(), StoreError> {
        let seq = self.next_seq;
        self.next_seq += 1;
        let path = self.seg_path(seq);
        let writer = SegmentWriter::create_with_options(&path, self.cfg.write_options)?;
        self.active_writer = Some((path, writer));
        self.active_ts_min = None;
        self.active_ts_max = None;
        Ok(())
    }

    pub fn push(
        &mut self,
        meta: &PacketMeta,
        flow_id: u32,
        derived_flags: u8,
    ) -> Result<(), StoreError> {
        let cur_min = self.active_ts_min.map_or(meta.ts_us, |m| m.min(meta.ts_us));
        let cur_max = self.active_ts_max.map_or(meta.ts_us, |m| m.max(meta.ts_us));
        self.active_ts_min = Some(cur_min);
        self.active_ts_max = Some(cur_max);

        let block_full = self.builder.push(meta, flow_id, derived_flags);
        if block_full {
            self.flush_active_block()?;
        }

        let need_rotate_size = self
            .active_writer
            .as_ref()
            .is_some_and(|(_, w)| w.bytes_on_disk() >= self.cfg.max_segment_bytes);
        let need_rotate_age = cur_max.saturating_sub(cur_min) >= self.cfg.max_segment_age_us
            && (!self.builder.is_empty()
                || self
                    .active_writer
                    .as_ref()
                    .is_some_and(|(_, w)| !w.blocks().is_empty()));

        if need_rotate_size || need_rotate_age {
            self.rotate(cur_max)?;
        }
        Ok(())
    }

    fn flush_active_block(&mut self) -> Result<(), StoreError> {
        if let Some((_, writer)) = self.active_writer.as_mut() {
            let _ = writer.flush_block(&mut self.builder)?;
        }
        Ok(())
    }

    pub fn rotate(&mut self, now_ts_us: u64) -> Result<(), StoreError> {
        self.flush_active_block()?;
        if let Some((path, mut writer)) = self.active_writer.take() {
            let blocks = writer.seal()?;
            if !blocks.is_empty() {
                let size_bytes = writer.bytes_on_disk();
                let ts_min = blocks.iter().map(|b| b.ts_min).min().unwrap_or(0);
                let ts_max = blocks.iter().map(|b| b.ts_max).max().unwrap_or(0);
                let reader = Arc::new(SegmentReader::open(&path)?);
                self.sealed.push_back(SealedSegmentInfo {
                    path,
                    size_bytes,
                    ts_min,
                    ts_max,
                    reader,
                });
            } else {
                drop(writer);
                let _ = std::fs::remove_file(&path);
            }
        }
        self.enforce_retention(now_ts_us);
        self.open_next_segment()?;
        Ok(())
    }

    pub fn finish(mut self, now_ts_us: u64) -> Result<MultiSegmentReader, StoreError> {
        self.flush_active_block()?;
        if let Some((path, mut writer)) = self.active_writer.take() {
            let blocks = writer.seal()?;
            if !blocks.is_empty() {
                let size_bytes = writer.bytes_on_disk();
                let ts_min = blocks.iter().map(|b| b.ts_min).min().unwrap_or(0);
                let ts_max = blocks.iter().map(|b| b.ts_max).max().unwrap_or(0);
                let reader = Arc::new(SegmentReader::open(&path)?);
                self.sealed.push_back(SealedSegmentInfo {
                    path,
                    size_bytes,
                    ts_min,
                    ts_max,
                    reader,
                });
            } else {
                drop(writer);
                let _ = std::fs::remove_file(&path);
            }
        }
        self.enforce_retention(now_ts_us);
        let readers = self.sealed.into_iter().map(|s| s.reader).collect();
        Ok(MultiSegmentReader::new(readers))
    }

    pub fn enforce_retention(&mut self, now_ts_us: u64) {
        // Retry previously deferred Windows file deletes if handles were dropped.
        self.deferred_unlink
            .retain(|p| std::fs::remove_file(p).is_err() && p.exists());

        let max_age_us = self.cfg.max_age_secs.saturating_mul(1_000_000);
        loop {
            if self.sealed.len() <= 1 {
                break;
            }
            let over_bytes = self.total_disk_bytes() > self.cfg.max_disk_bytes;
            let over_age = self.sealed.front().is_some_and(|oldest| {
                max_age_us > 0 && now_ts_us.saturating_sub(oldest.ts_max) > max_age_us
            });
            if !over_bytes && !over_age {
                break;
            }
            if let Some(evicted) = self.sealed.pop_front() {
                self.retention_deleted_segments += 1;
                if std::fs::remove_file(&evicted.path).is_err() && evicted.path.exists() {
                    self.deferred_unlink.push(evicted.path);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter::FilterAst;
    use crate::store::recover_and_seal_segment;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir_for(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("nc_rot_{tag}_{}_{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn mk_meta(ts_us: u64, seq: u32, port: u16) -> PacketMeta {
        PacketMeta {
            ts_us,
            wire_len: 100,
            payload_len: 46,
            src_ip: 0xC633_6401 + (seq % 4),
            dst_ip: 0xCB00_7102,
            seq,
            ack: seq + 1,
            cap_len: 100,
            src_port: port,
            dst_port: 443,
            window: 64_240,
            vlan_id: 0,
            proto: 6,
            tcp_flags: 0x18,
            ttl: 64,
            meta_flags: 0,
            dns_rcode: 0,
            ip_flags: 0x02,
        }
    }

    #[test]
    fn recovery_3block_killed_at_7_offsets_and_is_idempotent() {
        let dir = temp_dir_for("recover3");
        let path = dir.join("unsealed_3blk.nchr");
        let mut block_ends = Vec::new();
        {
            let mut writer = SegmentWriter::create(&path).unwrap();
            let mut builder = BlockBuilder::new();
            for blk in 0..3u64 {
                for r in 0..120u64 {
                    let i = blk * 120 + r;
                    builder.push(
                        &mk_meta(1_000_000 + i * 1_000, i as u32 + 1, 50_000 + (i % 7) as u16),
                        (i % 3) as u32 + 1,
                        0,
                    );
                }
                writer.flush_block(&mut builder).unwrap();
                block_ends.push(writer.bytes_on_disk());
            }
            // Deliberately drop writer WITHOUT calling seal()!
        }

        let orig = std::fs::read(&path).unwrap();
        let offsets = [
            block_ends[0] + 5,
            block_ends[0] + 64,
            block_ends[1] - 1,
            block_ends[1] + 10,
            block_ends[1] + 80,
            block_ends[2] - 17,
            block_ends[2] - 1,
        ];
        for (idx, cut) in offsets.into_iter().enumerate() {
            let expected_blocks = if cut < block_ends[1] { 1 } else { 2 };
            let test_p = dir.join(format!("cut_{idx}.nchr"));
            std::fs::write(&test_p, &orig[..cut as usize]).unwrap();

            let rep1 = recover_and_seal_segment(&test_p).unwrap();
            assert_eq!(rep1.recovered_blocks, expected_blocks);
            assert_eq!(rep1.total_packets, (expected_blocks as u64) * 120);
            assert!(rep1.truncated_tail_bytes > 0);

            // Second invocation MUST be strictly idempotent
            let rep2 = recover_and_seal_segment(&test_p).unwrap();
            assert_eq!(rep2.recovered_blocks, expected_blocks);
            assert_eq!(rep2.total_packets, rep1.total_packets);
            assert_eq!(rep2.truncated_tail_bytes, 0);

            let reader = SegmentReader::open(&test_p).unwrap();
            assert_eq!(reader.blocks().len(), expected_blocks);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotation_cross_seam_cursor_pagination_and_retention_arc_handle() {
        let dir = temp_dir_for("seam");
        let cfg = RotationConfig {
            max_segment_bytes: 1_500, // force frequent rotation
            max_segment_age_us: 2_000_000,
            max_disk_bytes: 50 * 1024 * 1024,
            max_age_secs: 86_400,
            write_options: WriteOptions::default(),
        };
        let mut mgr = MultiSegmentWriter::new(&dir, "seg", cfg).unwrap();
        let mut all_rows = Vec::new();
        for i in 0..300u64 {
            // 10ms steps -> 3 seconds span -> rotates multiple segments by both size and age
            let ts = 10_000_000 + (i / 3) * 30_000; // intentional equal-ts ties across seams!
            let m = mk_meta(ts, (i + 1) as u32, 40_000 + (i % 5) as u16);
            mgr.push(&m, (i % 4) as u32 + 1, 0).unwrap();
            if i % 40 == 39 {
                let _ = mgr.flush_active_block();
            }
            all_rows.push(m);
        }
        let multi = mgr.finish(20_000_000).unwrap();
        assert!(
            multi.segments().len() >= 2,
            "expected multi-segment split, got {}",
            multi.segments().len()
        );

        // Differential cursor pagination across seams (`limit = 17` forces seam crossings)
        let flt = FilterAst::parse("proto=tcp").unwrap();
        let mut collected = Vec::new();
        let mut cursor = None;
        loop {
            let page = multi
                .scan_ast_cursor_with_cancel(0, u64::MAX, &flt, cursor, 17, || false)
                .unwrap();
            collected.extend(page.rows.iter().map(|r| r.row.meta.seq));
            if !page.has_more {
                break;
            }
            cursor = Some((page.next_cursor_ts_us, page.next_cursor_seq));
        }
        let expected: Vec<u32> = all_rows.iter().map(|m| m.seq).collect();
        assert_eq!(collected, expected);

        // Retention eviction test while holding an Arc<SegmentReader> on oldest segment
        let dir_ret = temp_dir_for("ret");
        let ret_cfg = RotationConfig {
            max_segment_bytes: 1_000,
            max_segment_age_us: 1_000_000,
            max_disk_bytes: 3_500, // tighter than 5 segments -> evicts oldest
            max_age_secs: 86_400,
            write_options: WriteOptions::default(),
        };
        let mut ret_mgr = MultiSegmentWriter::new(&dir_ret, "ret", ret_cfg).unwrap();
        for seg_idx in 0..5u64 {
            for r in 0..30u64 {
                let i = seg_idx * 30 + r;
                ret_mgr
                    .push(&mk_meta(1_000_000 + i * 50_000, i as u32 + 1, 8080), 1, 0)
                    .unwrap();
            }
            ret_mgr
                .rotate(1_000_000 + (seg_idx + 1) * 30 * 50_000)
                .unwrap();
        }
        assert!(ret_mgr.retention_deleted_segments() > 0);
        let _ = ret_mgr.finish(9_999_999);

        // Explicit Unix open-handle unlinked inode survival test
        #[cfg(unix)]
        {
            let hold_dir = temp_dir_for("unlink");
            let hold_path = hold_dir.join("held.nchr");
            let mut w = SegmentWriter::create(&hold_path).unwrap();
            let mut b = BlockBuilder::new();
            b.push(&mk_meta(5_000_000, 99, 443), 1, 0);
            w.flush_block(&mut b).unwrap();
            w.seal().unwrap();
            let held_reader = Arc::new(SegmentReader::open(&hold_path).unwrap());
            std::fs::remove_file(&hold_path).unwrap();
            let rows = held_reader
                .scan(0, u64::MAX, &crate::store::QueryFilter::default(), 10)
                .unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].meta.seq, 99);
            let _ = std::fs::remove_dir_all(&hold_dir);
        }

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir_ret);
    }
}
