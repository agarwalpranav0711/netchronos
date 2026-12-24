//! `NCP1` aligned binary packet wire frame encoder (40B header + 8B-aligned columns).

use bytes::{BufMut, Bytes, BytesMut};
use nc_engine::store::CursorScanRow;

pub const NCP1_MAGIC: [u8; 4] = *b"NCP1";
pub const NCP1_VERSION: u16 = 1;
pub const NCP1_HEADER_LEN: usize = 40;
pub const NCP1_FLAG_HAS_MORE: u16 = 1 << 0;
pub const NCP1_FLAG_TS_U64: u16 = 1 << 1;
pub const MAX_PACKETS_PER_FRAME: usize = 50_000;
const DELTA_SPAN_THRESHOLD_US: u64 = 4_000_000_000; // 4,000 s (< u32::MAX us)

#[inline]
pub const fn align8(n: usize) -> usize {
    (n + 7) & !7
}

#[derive(Debug)]
pub enum Ncp1Error {
    TooManyRows(usize),
}

impl std::fmt::Display for Ncp1Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooManyRows(n) => {
                write!(f, "packet count {n} exceeds max {MAX_PACKETS_PER_FRAME}")
            }
        }
    }
}

impl std::error::Error for Ncp1Error {}

/// Encodes packet rows into an `NCP1` binary payload (40B LE header + `align8` columns).
///
/// Column layout (every column starts at an 8-byte boundary):
/// 1. `ts_us: u64[]` (if `FLAG_TS_U64`) else `dt_us: u32[]`
/// 2. `flow_id: u32[]`, `src_ip: u32[]`, `dst_ip: u32[]`, `seq: u32[]`, `ack: u32[]`, `payload_len: u32[]`
/// 3. `src_port: u16[]`, `dst_port: u16[]`, `wire_len: u16[]`, `cap_len: u16[]`, `window: u16[]`
/// 4. `proto: u8[]`, `tcp_flags: u8[]`, `derived_flags: u8[]`, `meta_flags: u8[]`
pub fn encode_ncp1(
    rows: &[CursorScanRow],
    fallback_base_ts_us: u64,
    has_more: bool,
    next_cursor_ts_us: u64,
    next_cursor_seq: u32,
    scanned_blocks: u64,
) -> Result<Bytes, Ncp1Error> {
    if rows.len() > MAX_PACKETS_PER_FRAME {
        return Err(Ncp1Error::TooManyRows(rows.len()));
    }
    let count = rows.len();
    let (base_ts_us, min_ts, max_ts) = if let Some(first) = rows.first() {
        let mut lo = first.row.meta.ts_us;
        let mut hi = lo;
        for r in rows {
            lo = lo.min(r.row.meta.ts_us);
            hi = hi.max(r.row.meta.ts_us);
        }
        (lo, lo, hi)
    } else {
        (
            fallback_base_ts_us,
            fallback_base_ts_us,
            fallback_base_ts_us,
        )
    };

    let ts_u64_mode = max_ts.saturating_sub(min_ts) > DELTA_SPAN_THRESHOLD_US;
    let mut flags = 0u16;
    if has_more {
        flags |= NCP1_FLAG_HAS_MORE;
    }
    if ts_u64_mode {
        flags |= NCP1_FLAG_TS_U64;
    }

    let col_u64_padded = align8(count * 8);
    let col_u32_padded = align8(count * 4);
    let col_u16_padded = align8(count * 2);
    let col_u8_padded = align8(count);

    let ts_bytes = if ts_u64_mode {
        col_u64_padded
    } else {
        col_u32_padded
    };
    let total_bytes =
        NCP1_HEADER_LEN + ts_bytes + 6 * col_u32_padded + 5 * col_u16_padded + 4 * col_u8_padded;

    let mut buf = BytesMut::with_capacity(total_bytes);
    buf.put_slice(&NCP1_MAGIC);
    buf.put_u16_le(NCP1_VERSION);
    buf.put_u16_le(flags);
    buf.put_u64_le(base_ts_us);
    buf.put_u64_le(if has_more { next_cursor_ts_us } else { 0 });
    buf.put_u32_le(count as u32);
    buf.put_u32_le(if has_more { next_cursor_seq } else { 0 });
    buf.put_u64_le(scanned_blocks);
    debug_assert_eq!(buf.len(), NCP1_HEADER_LEN);

    let pad_to_8 = |b: &mut BytesMut, raw_len: usize| {
        let target = align8(raw_len);
        for _ in raw_len..target {
            b.put_u8(0);
        }
    };

    if ts_u64_mode {
        for r in rows {
            buf.put_u64_le(r.row.meta.ts_us);
        }
    } else {
        for r in rows {
            let dt = r.row.meta.ts_us.saturating_sub(base_ts_us) as u32;
            buf.put_u32_le(dt);
        }
        pad_to_8(&mut buf, count * 4);
    }

    // 6x u32 columns
    for r in rows {
        buf.put_u32_le(r.row.flow_id);
    }
    pad_to_8(&mut buf, count * 4);

    for r in rows {
        buf.put_u32_le(r.row.meta.src_ip);
    }
    pad_to_8(&mut buf, count * 4);

    for r in rows {
        buf.put_u32_le(r.row.meta.dst_ip);
    }
    pad_to_8(&mut buf, count * 4);

    for r in rows {
        buf.put_u32_le(r.row.meta.seq);
    }
    pad_to_8(&mut buf, count * 4);

    for r in rows {
        buf.put_u32_le(r.row.meta.ack);
    }
    pad_to_8(&mut buf, count * 4);

    for r in rows {
        buf.put_u32_le(r.row.meta.payload_len);
    }
    pad_to_8(&mut buf, count * 4);

    // 5x u16 columns
    for r in rows {
        buf.put_u16_le(r.row.meta.src_port);
    }
    pad_to_8(&mut buf, count * 2);

    for r in rows {
        buf.put_u16_le(r.row.meta.dst_port);
    }
    pad_to_8(&mut buf, count * 2);

    for r in rows {
        let wl = r.row.meta.wire_len.min(u32::from(u16::MAX)) as u16;
        buf.put_u16_le(wl);
    }
    pad_to_8(&mut buf, count * 2);

    for r in rows {
        buf.put_u16_le(r.row.meta.cap_len);
    }
    pad_to_8(&mut buf, count * 2);

    for r in rows {
        buf.put_u16_le(r.row.meta.window);
    }
    pad_to_8(&mut buf, count * 2);

    // 4x u8 columns
    for r in rows {
        buf.put_u8(r.row.meta.proto);
    }
    pad_to_8(&mut buf, count);

    for r in rows {
        buf.put_u8(r.row.meta.tcp_flags);
    }
    pad_to_8(&mut buf, count);

    for r in rows {
        buf.put_u8(r.row.derived_flags);
    }
    pad_to_8(&mut buf, count);

    for r in rows {
        buf.put_u8(r.row.meta.meta_flags);
    }
    pad_to_8(&mut buf, count);

    debug_assert_eq!(buf.len(), total_bytes);
    Ok(buf.freeze())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nc_engine::store::ScannedRow;
    use nc_parse::PacketMeta;

    fn sample_rows(count: usize, span_step_us: u64, base_ts: u64) -> Vec<CursorScanRow> {
        (0..count)
            .map(|i| CursorScanRow {
                global_seq: i as u32,
                row: ScannedRow {
                    meta: PacketMeta {
                        ts_us: base_ts + (i as u64) * span_step_us,
                        wire_len: 74 + (i as u32) * 10,
                        payload_len: (i as u32) * 10,
                        src_ip: 0xC633_6401 + i as u32,
                        dst_ip: 0xCB00_7102,
                        seq: 10_000 + (i as u32) * 100,
                        ack: 20_000 + (i as u32) * 50,
                        cap_len: 74,
                        src_port: 50_000 + i as u16,
                        dst_port: 443,
                        window: 64_240,
                        vlan_id: 0,
                        proto: 6,
                        tcp_flags: if i == 0 { 0x02 } else { 0x10 },
                        ttl: 64,
                        meta_flags: 0,
                        dns_rcode: 0,
                        ip_flags: 0x02,
                    },
                    flow_id: 42,
                    derived_flags: if i % 2 == 1 { 0x01 } else { 0 },
                },
            })
            .collect()
    }

    #[test]
    fn ncp1_columns_start_on_8_byte_boundaries_for_delta_and_u64_modes() {
        for (count, step, expect_u64) in [
            (0usize, 1_000u64, false),
            (1, 1_000, false),
            (3, 50_000, false),
            (17, 10_000, false),
            (3, 2_500_000_000, true), // 5000s span -> FLAG_TS_U64
        ] {
            let rows = sample_rows(count, step, 4_503_599_627_370_496); // ~2^52
            let frame = encode_ncp1(&rows, 4_503_599_627_370_496, true, 123, 4, 2).unwrap();
            let flags = u16::from_le_bytes([frame[6], frame[7]]);
            assert_eq!((flags & NCP1_FLAG_TS_U64) != 0, expect_u64);
            let mut off = NCP1_HEADER_LEN;
            assert_eq!(off % 8, 0);
            off = align8(off + count * if expect_u64 { 8 } else { 4 });
            for _ in 0..6 {
                assert_eq!(off % 8, 0);
                off = align8(off + count * 4);
            }
            for _ in 0..5 {
                assert_eq!(off % 8, 0);
                off = align8(off + count * 2);
            }
            for _ in 0..4 {
                assert_eq!(off % 8, 0);
                off = align8(off + count);
            }
            assert_eq!(frame.len(), off);
        }
    }

    #[test]
    #[ignore = "run manually to regenerate web/testdata/ncp1_*.bin fixtures"]
    fn write_ncp1_web_fixtures() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web/testdata");
        std::fs::create_dir_all(&dir).unwrap();

        let f0 = encode_ncp1(&[], 1_766_534_400_000_000, false, 0, 0, 1).unwrap();
        std::fs::write(dir.join("ncp1_count_0.bin"), f0).unwrap();

        let rows3 = sample_rows(3, 1_500, 1_766_534_400_000_000);
        let f3 = encode_ncp1(&rows3, 0, true, 1_766_534_400_003_000, 2, 1).unwrap();
        std::fs::write(dir.join("ncp1_count_3.bin"), f3).unwrap();

        // Span > 4,000 s and timestamp near 2^52 (4_503_599_627_370_496 us)
        let rows_u64 = sample_rows(3, 2_500_000_000, 4_503_599_627_370_496);
        let fu64 = encode_ncp1(&rows_u64, 0, false, 0, 0, 3).unwrap();
        std::fs::write(dir.join("ncp1_ts64_large_span.bin"), fu64).unwrap();
    }
}
