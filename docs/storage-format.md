# NetChronos Storage Format (`.nchr` v1)

All multi-byte integers are **little-endian**. All file headers, block preambles, column payload starts, footers, and trailers sit on **8-byte boundaries**.

---

## 1. File Header (`64 bytes` at `0x00`)

| Offset | Size | Field | Description |
|---|---:|---|---|
| `0x00` | 4 | `magic` | `"NCHR"` (`4E 43 48 52`) |
| `0x04` | 2 | `format_version` | `1` (note: Day-6 `v0` prototype is superseded by `v1`) |
| `0x06` | 2 | `header_size` | `64` |
| `0x08` | 8 | `segment_id` | Monotonic segment identifier (cache key namespace) |
| `0x10` | 8 | `created_unix_us` | Segment creation timestamp (`0` allowed in offline replay) |
| `0x18` | 4 | `file_flags` | `bit 0 = FLAG_IP_ANONYMIZED (1)` (`--anonymize prefix\|unlink`); remaining bits `0` |
| `0x1C` | 2 | `schema_version` | `1` (18 columns per packet row) |
| `0x1E` | 2 | `max_block_log2` | `16` (`65_536` max rows/block) |
| `0x20` | 28 | `reserved` | Zero-filled (`0`) |
| `0x3C` | 4 | `header_crc32c` | **CRC32C** over `0x00..0x3C` |

---

## 2. Columnar Blocks (up to `65,536` rows, starting at `0x40`)

Each block consists of:

### 2.1 Block Preamble (`64 bytes`)
- `0x00..0x04`: `magic = "NBLK"`
- `0x04..0x08`: `body_padded_len: u32` (`<= 16 MiB`, multiple of 8)
- `0x08..0x0C`: `packet_count: u32` (`1..=65_536`)
- `0x0C..0x0E`: `col_count: u16` (`1..=64`, `18` in `schema_version = 1`)
- `0x0E`: `compression_flags: u8` (`bit 0 = has_lz4`)
- `0x0F`: `block_flags: u8` (`b0: TS_MONO`, `b1: HAS_RETX`, `b2: HAS_FRAG`, `b3: HAS_DNS`)
- `0x10..0x18`: `ts_min: u64`, `0x18..0x20`: `ts_max: u64`
- `0x20..0x22`: `tcp_flag_summary: u16` (bitwise OR of block TCP flags)
- `0x22..0x24`: `proto_summary: u16` (`b0: TCP`, `b1: UDP`, `b2: other`)
- `0x24`: `derived_summary: u8` (bitwise OR of `derived_flags`)
- `0x28..0x2C`: `uncompressed_body_len: u32`
- `0x38..0x3C`: `dir_crc32c: u32` (**Stage 2 CRC32C** over directory bytes)
- `0x3C..0x40`: `preamble_crc32c: u32` (**Stage 1 CRC32C** over `0x00..0x3C`)

Reader safety guards checked **before** any allocation: `packet_count in 1..=65_536`, `col_count in 1..=64`, `body_padded_len <= 16 MiB`, `(64 + body_padded_len) % 8 == 0`, and `preamble_crc32c` match.

### 2.2 Column Chunk Directory (`col_count * 24 bytes`)
Per column (`24 B`): `col_id: u16`, `encoding: u8` (`0=Raw, 1=Constant, 2=Dod128, 3=DictBitpack, 4=Rle, 5=Bitpack, 6=Leb128`), `codec: u8` (`0=None, 1=Lz4`), `offset_in_block: u32` (`>= align8(64 + dir_len)`, `% 8 == 0`), `compressed_len: u32`, `uncompressed_len: u32` (`<= 16 MiB`), `col_crc32c: u32` (**Stage 3 CRC32C**), `reserved: u32 = 0`.

### 2.3 Column Schema (`col_id` `0..=17`)
`TsUs(u64)`, `WireLen(u32)`, `PayloadLen(u32)`, `SrcIp(u32)`, `DstIp(u32)`, `Seq(u32)`, `Ack(u32)`, `FlowId(u32)`, `SrcPort(u16)`, `DstPort(u16)`, `Window(u16)`, `CapLen(u16)`, `Proto(u8)`, `TcpFlags(u8)`, `MetaFlags(u8)`, `DerivedFlags(u8)`, `Ttl(u8)`, `DnsRcode(u8)`.

Adaptive rules:
- `Constant` when all rows in the block match (`1..8 B` payload).
- `Dod128` (`t0 + i128 DoD + ZigZag + LEB128`) handles arbitrary `u64` wrap/NTP backward jumps without panic.
- `DictBitpack` caps dictionaries at `4,096` distinct keys and aborts immediately to `Raw` on entry `4097`.
- Any encoded column `>= 90%` of raw length falls back to `Raw`.
- `lz4_flex` tests the first 4 KiB and is emitted only if the column shrinks by `>= 2%`.

---

## 3. Footer (`48 + K*56 + 8` bytes) & Trailer (`32 bytes` at EOF)

Written at segment seal:
- **Footer Header (`48 B`):** `magic="FOOT"`, `block_count: u32`, `total_packets: u64`, `seg_ts_min: u64`, `seg_ts_max: u64`, `is_monotonic: u8`, `entry_size: u32 = 56`.
- **Sparse Block Entries (`56 B` each):** `block_offset: u64`, `block_total_bytes: u32`, `packet_count: u32`, `ts_min: u64`, `ts_max: u64`, **`max_ts_prefix: u64`**, **`min_ts_suffix: u64`**, summaries (`tcp_flag_summary`, `proto_summary`, `derived_summary`, `block_flags`).
- **Footer Integrity Tail (`8 B`):** `footer_crc32c: u32`, `pad: u32 = 0`.
- **Segment Trailer (`32 B`):** `footer_offset: u64`, `footer_len: u64`, `block_count: u32`, `trailer_flags: u32 = 0`, `trailer_crc32c: u32`, `magic = "NHCE"`.

Unsealed/crashed files missing a valid trailer fall back to `recover_and_seal_segment`, which validates all 3 CRC32C stages per block, truncates any partial tail block, and writes a fresh Footer + Trailer.

---

## 4. Companion Integrity-Checked Store Files

Every persisted capture shares the same filename stem with independent versioned binary formats protected by **CRC32C**:
- **`.nagg`** (`NAGG` magic, v1): Serialized multi-resolution pyramid (`1 ms`, `10 ms`, `100 ms`, `1 s`, `10 s` sparse buckets + compact `DDSketch` latency buckets from `10 ms` up + `late_packets`).
- **`.nflw`** (`NFLW` magic, v1): Persisted evicted + final `FlowSummary` records (`112 B` fixed records) feeding `FlowIndex` `/api/v1/flows` queries.
- **`.ninc`** (`NINC` magic, v1): Persisted `IncidentRecord` timeline markers, `capture_mode`, `warmup_done`, and `SpaceSavingTopK` top offenders.


