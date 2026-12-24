//! `NCB1` aligned binary bucket wire frame encoder (40B header + 8B-aligned columns).

use bytes::{BufMut, Bytes, BytesMut};
use nc_engine::rollup::Bucket1s;

pub const NCB1_MAGIC: [u8; 4] = *b"NCB1";
pub const NCB1_VERSION: u16 = 1;
pub const NCB1_HEADER_LEN: usize = 40;
pub const NCB1_FLAG_LIVE_EDGE: u16 = 1 << 0;
pub const RES_1S_US: u64 = 1_000_000;
pub const MAX_BUCKETS_PER_FRAME: usize = 100_000;

#[inline]
pub const fn align8(n: usize) -> usize {
    (n + 7) & !7
}

#[derive(Debug)]
pub enum EncodeError {
    TooManyBuckets(usize),
    DeltaOverflow { bucket_ts: u64, base_ts: u64 },
}

impl std::fmt::Display for EncodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooManyBuckets(n) => {
                write!(f, "bucket count {n} exceeds max {MAX_BUCKETS_PER_FRAME}")
            }
            Self::DeltaOverflow { bucket_ts, base_ts } => {
                write!(
                    f,
                    "dt_ticks overflow for bucket_ts={bucket_ts}, base_ts={base_ts}"
                )
            }
        }
    }
}

impl std::error::Error for EncodeError {}

/// Encodes sparse 1-second buckets into an `NCB1` binary payload.
///
/// Column layout (every column starts at an 8-byte boundary):
/// `bytes: u64[]`, `dt_ticks: u32[]`, `packets: u32[]`, `syn: u32[]`, `rst: u32[]`,
/// `retx: u32[]`, `rtt_p50_us: u32[]`, `rtt_p99_us: u32[]`, `drops: u32[]`, `peak_1ms_pps: u32[]`.
pub fn encode_ncb1(
    buckets: &[Bucket1s],
    fallback_base_ts_us: u64,
    res_us: u64,
    flags: u16,
    sealed_before_ts_us: u64,
) -> Result<Bytes, EncodeError> {
    if buckets.len() > MAX_BUCKETS_PER_FRAME {
        return Err(EncodeError::TooManyBuckets(buckets.len()));
    }
    let count = buckets.len();
    let base_ts_us = buckets.first().map_or(fallback_base_ts_us, |b| b.ts_us);
    let col_u64_padded = align8(count * 8);
    let col_u32_padded = align8(count * 4);
    let total_bytes = NCB1_HEADER_LEN + col_u64_padded + 9 * col_u32_padded;

    let mut buf = BytesMut::with_capacity(total_bytes);
    buf.put_slice(&NCB1_MAGIC);
    buf.put_u16_le(NCB1_VERSION);
    buf.put_u16_le(flags);
    buf.put_u64_le(base_ts_us);
    buf.put_u64_le(res_us);
    buf.put_u32_le(count as u32);
    buf.put_u32_le(0);
    buf.put_u64_le(sealed_before_ts_us);
    debug_assert_eq!(buf.len(), NCB1_HEADER_LEN);

    let needs_u32_pad = !(count * 4).is_multiple_of(8);

    // 1. bytes: u64[]
    for b in buckets {
        buf.put_u64_le(b.bytes);
    }

    // 2. dt_ticks: u32[]
    for b in buckets {
        let delta_ticks = (b.ts_us.saturating_sub(base_ts_us)) / res_us.max(1);
        let tick = u32::try_from(delta_ticks).map_err(|_| EncodeError::DeltaOverflow {
            bucket_ts: b.ts_us,
            base_ts: base_ts_us,
        })?;
        buf.put_u32_le(tick);
    }
    if needs_u32_pad {
        buf.put_u32_le(0);
    }

    macro_rules! push_u32_col {
        ($field:ident) => {
            for b in buckets {
                buf.put_u32_le(b.$field);
            }
            if needs_u32_pad {
                buf.put_u32_le(0);
            }
        };
    }

    push_u32_col!(packets);
    push_u32_col!(syn);
    push_u32_col!(rst);
    push_u32_col!(retx);
    push_u32_col!(rtt_p50_us);
    push_u32_col!(rtt_p99_us);
    push_u32_col!(drops);
    push_u32_col!(peak_1ms_pps);

    debug_assert_eq!(buf.len(), total_bytes);
    Ok(buf.freeze())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ncb1_columns_start_on_8_byte_boundaries_even_for_odd_counts() {
        for count in [0usize, 1, 3, 17] {
            let buckets: Vec<Bucket1s> = (0..count)
                .map(|i| Bucket1s {
                    ts_us: 1_766_534_400_000_000 + (i as u64) * 2 * RES_1S_US,
                    bytes: 1_000 + i as u64 * 123,
                    packets: 10 + i as u32,
                    syn: (i % 3) as u32,
                    rst: (i % 2) as u32,
                    retx: 0,
                    rtt_p50_us: 0,
                    rtt_p99_us: 0,
                    rtt_min_us: u32::MAX,
                    rtt_max_us: 0,
                    rtt_sum_us: 0,
                    rtt_count: 0,
                    drops: 0,
                    peak_1ms_pps: 5_000 + i as u32 * 1_000,
                })
                .collect();
            let frame = encode_ncb1(&buckets, 0, RES_1S_US, 0, 1_766_534_500_000_000).unwrap();
            let mut off = NCB1_HEADER_LEN;
            assert_eq!(off % 8, 0);
            off = align8(off + count * 8); // after bytes u64[]
            for col in 0..9 {
                assert_eq!(
                    off % 8,
                    0,
                    "column {col} not 8-byte aligned for count={count}"
                );
                off = align8(off + count * 4);
            }
            assert_eq!(frame.len(), off);
        }
    }
}
