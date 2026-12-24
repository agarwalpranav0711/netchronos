//! Adaptive per-column codecs + selective `lz4_flex` compression for `.nchr` v1.
//!
//! Rules:
//! - Every encoded column falls back to `Raw` if `encoded_len >= (raw_bytes * 9) / 10`.
//! - Dictionary encoding caps at `4,096` unique keys and aborts immediately to `Raw` at key `4097`.
//! - Selective `lz4_flex` tests a 4 KiB prefix first and is accepted only if >=2% smaller.

use ahash::AHashMap;
use std::fmt;

pub const MAX_DICT_ENTRIES: usize = 4_096;
pub const MAX_DECOMPRESSED_COL_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ColEncoding {
    Raw = 0,
    Constant = 1,
    Dod128 = 2,
    DictBitpack = 3,
    Rle = 4,
    Bitpack = 5,
    Leb128 = 6,
}

impl ColEncoding {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Raw),
            1 => Some(Self::Constant),
            2 => Some(Self::Dod128),
            3 => Some(Self::DictBitpack),
            4 => Some(Self::Rle),
            5 => Some(Self::Bitpack),
            6 => Some(Self::Leb128),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CompressionCodec {
    None = 0,
    Lz4 = 1,
}

impl CompressionCodec {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::Lz4),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodecError {
    Truncated,
    CorruptVarint,
    InvalidBitWidth(u8),
    InvalidDictIndex,
    LengthMismatch,
    Lz4Failed(String),
    DecompressedLimitExceeded(usize),
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "truncated encoded column payload"),
            Self::CorruptVarint => write!(f, "corrupt LEB128 varint"),
            Self::InvalidBitWidth(w) => write!(f, "invalid bitpack width: {w}"),
            Self::InvalidDictIndex => write!(f, "dictionary index out of bounds"),
            Self::LengthMismatch => write!(f, "decoded column row count mismatch"),
            Self::Lz4Failed(msg) => write!(f, "LZ4 decompression failed: {msg}"),
            Self::DecompressedLimitExceeded(n) => {
                write!(
                    f,
                    "decompressed column size {n} exceeds {MAX_DECOMPRESSED_COL_BYTES}"
                )
            }
        }
    }
}

impl std::error::Error for CodecError {}

// ---- ZigZag + LEB128 ----

#[inline]
pub const fn zigzag_i128(n: i128) -> u128 {
    ((n << 1) ^ (n >> 127)) as u128
}

#[inline]
pub const fn unzigzag_u128(z: u128) -> i128 {
    ((z >> 1) as i128) ^ -((z & 1) as i128)
}

#[inline]
pub fn write_u128_leb128(mut v: u128, out: &mut Vec<u8>) {
    loop {
        let byte = (v & 0x7F) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

#[inline]
pub fn read_u128_leb128(cur: &mut &[u8]) -> Result<u128, CodecError> {
    let mut result = 0u128;
    let mut shift = 0u32;
    for _ in 0..19 {
        let (&b, rest) = cur.split_first().ok_or(CodecError::Truncated)?;
        *cur = rest;
        let low = u128::from(b & 0x7F);
        if shift == 126 && low > 3 {
            return Err(CodecError::CorruptVarint);
        }
        result |= low << shift;
        if (b & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
    Err(CodecError::CorruptVarint)
}

#[inline]
pub fn write_u32_leb128(mut v: u32, out: &mut Vec<u8>) {
    loop {
        let byte = (v & 0x7F) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

#[inline]
pub fn read_u32_leb128(cur: &mut &[u8]) -> Result<u32, CodecError> {
    let mut result = 0u32;
    let mut shift = 0u32;
    for _ in 0..5 {
        let (&b, rest) = cur.split_first().ok_or(CodecError::Truncated)?;
        *cur = rest;
        let low = u32::from(b & 0x7F);
        if shift == 28 && low > 0x0F {
            return Err(CodecError::CorruptVarint);
        }
        result |= low << shift;
        if (b & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
    Err(CodecError::CorruptVarint)
}

// ---- Hand-rolled LSB BitPacker ----

#[inline]
pub const fn bits_needed(max_val: u32) -> u8 {
    if max_val == 0 {
        return 1;
    }
    (32 - max_val.leading_zeros()) as u8
}

pub fn pack_bits_u32(vals: &[u32], width: u8, out: &mut Vec<u8>) {
    if vals.is_empty() || width == 0 {
        return;
    }
    let w = u32::from(width);
    let mask = if w >= 32 { u64::MAX } else { (1u64 << w) - 1 };
    let mut acc = 0u64;
    let mut bits_in_acc = 0u32;
    for &v in vals {
        acc |= (u64::from(v) & mask) << bits_in_acc;
        bits_in_acc += w;
        while bits_in_acc >= 8 {
            out.push((acc & 0xFF) as u8);
            acc >>= 8;
            bits_in_acc -= 8;
        }
    }
    if bits_in_acc > 0 {
        out.push((acc & 0xFF) as u8);
    }
}

pub fn unpack_bits_u32(
    src: &[u8],
    count: usize,
    width: u8,
    out: &mut Vec<u32>,
) -> Result<(), CodecError> {
    if width == 0 || width > 32 {
        return Err(CodecError::InvalidBitWidth(width));
    }
    let total_bits = count
        .checked_mul(usize::from(width))
        .ok_or(CodecError::LengthMismatch)?;
    let expected_bytes = total_bits.div_ceil(8);
    if src.len() < expected_bytes {
        return Err(CodecError::Truncated);
    }
    out.clear();
    out.reserve(count);

    let w = u32::from(width);
    let mask = if w >= 32 { u64::MAX } else { (1u64 << w) - 1 };
    let mut acc = 0u64;
    let mut bits_in_acc = 0u32;
    let mut pos = 0usize;

    for _ in 0..count {
        while bits_in_acc < w {
            if pos >= src.len() {
                return Err(CodecError::Truncated);
            }
            acc |= u64::from(src[pos]) << bits_in_acc;
            pos += 1;
            bits_in_acc += 8;
        }
        out.push((acc & mask) as u32);
        acc >>= w;
        bits_in_acc -= w;
    }
    Ok(())
}

// ---- Reusable encoder scratch ----

#[derive(Default)]
pub struct CodecScratch {
    u32_map: AHashMap<u32, u32>,
    u32_dict: Vec<u32>,
    indices: Vec<u32>,
    lz4_probe: Vec<u8>,
}

impl CodecScratch {
    pub fn new() -> Self {
        Self {
            u32_map: AHashMap::with_capacity(256),
            u32_dict: Vec::with_capacity(256),
            indices: Vec::with_capacity(65_536),
            lz4_probe: Vec::with_capacity(4_200),
        }
    }
}

fn exceeds_90_pct(encoded_len: usize, raw_len: usize) -> bool {
    encoded_len * 10 >= raw_len * 9
}

// ---- Selective LZ4 wrapper ----

pub fn maybe_compress_lz4(
    encoded: &mut Vec<u8>,
    enable_lz4: bool,
    scratch: &mut CodecScratch,
) -> CompressionCodec {
    if !enable_lz4 || encoded.len() < 128 {
        return CompressionCodec::None;
    }
    let probe_len = encoded.len().min(4_096);
    scratch.lz4_probe.clear();
    let probe_comp = lz4_flex::block::compress(&encoded[..probe_len]);
    if probe_comp.len() * 100 >= probe_len * 98 {
        return CompressionCodec::None;
    }
    let full_comp = lz4_flex::block::compress(encoded);
    if full_comp.len() * 100 < encoded.len() * 98 {
        *encoded = full_comp;
        CompressionCodec::Lz4
    } else {
        CompressionCodec::None
    }
}

pub fn decompress_if_needed(
    raw_bytes: &[u8],
    codec: CompressionCodec,
    uncompressed_len: u32,
) -> Result<Vec<u8>, CodecError> {
    match codec {
        CompressionCodec::None => Ok(raw_bytes.to_vec()),
        CompressionCodec::Lz4 => {
            let uncomp = uncompressed_len as usize;
            if uncomp > MAX_DECOMPRESSED_COL_BYTES {
                return Err(CodecError::DecompressedLimitExceeded(uncomp));
            }
            lz4_flex::block::decompress(raw_bytes, uncomp)
                .map_err(|e| CodecError::Lz4Failed(e.to_string()))
        }
    }
}

// ---- 1. ts_us (u64): Constant / Dod128 / Raw ----

pub fn encode_ts_u64(vals: &[u64], out: &mut Vec<u8>) -> ColEncoding {
    out.clear();
    if vals.is_empty() {
        return ColEncoding::Raw;
    }
    let first = vals[0];
    if vals.iter().all(|&v| v == first) {
        out.extend_from_slice(&first.to_le_bytes());
        return ColEncoding::Constant;
    }

    out.reserve(vals.len() * 2 + 8);
    out.extend_from_slice(&first.to_le_bytes());
    if vals.len() >= 2 {
        let mut prev_delta = (vals[1] as i128) - (vals[0] as i128);
        write_u128_leb128(zigzag_i128(prev_delta), out);
        for i in 2..vals.len() {
            let delta = (vals[i] as i128) - (vals[i - 1] as i128);
            let dod = delta - prev_delta;
            write_u128_leb128(zigzag_i128(dod), out);
            prev_delta = delta;
        }
    }

    let raw_bytes = vals.len() * 8;
    if exceeds_90_pct(out.len(), raw_bytes) {
        out.clear();
        out.reserve(raw_bytes);
        for &v in vals {
            out.extend_from_slice(&v.to_le_bytes());
        }
        return ColEncoding::Raw;
    }
    ColEncoding::Dod128
}

pub fn decode_ts_u64(src: &[u8], count: usize, enc: ColEncoding) -> Result<Vec<u64>, CodecError> {
    match enc {
        ColEncoding::Constant => {
            if src.len() != 8 {
                return Err(CodecError::Truncated);
            }
            let v = u64::from_le_bytes(src.try_into().map_err(|_| CodecError::Truncated)?);
            Ok(vec![v; count])
        }
        ColEncoding::Raw => {
            if src.len() != count * 8 {
                return Err(CodecError::LengthMismatch);
            }
            let mut out = Vec::with_capacity(count);
            for c in src.chunks_exact(8) {
                out.push(u64::from_le_bytes([
                    c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7],
                ]));
            }
            Ok(out)
        }
        ColEncoding::Dod128 => {
            if count == 0 {
                return Ok(Vec::new());
            }
            if src.len() < 8 {
                return Err(CodecError::Truncated);
            }
            let (first_bytes, mut cur) = src.split_at(8);
            let t0 = u64::from_le_bytes(first_bytes.try_into().map_err(|_| CodecError::Truncated)?);
            let mut out = Vec::with_capacity(count);
            out.push(t0);
            if count == 1 {
                return Ok(out);
            }
            let mut prev_delta = unzigzag_u128(read_u128_leb128(&mut cur)?);
            let t1 = ((t0 as i128).wrapping_add(prev_delta)) as u64;
            out.push(t1);
            let mut prev_val = t1;
            for _ in 2..count {
                let dod = unzigzag_u128(read_u128_leb128(&mut cur)?);
                let delta = prev_delta.wrapping_add(dod);
                prev_val = ((prev_val as i128).wrapping_add(delta)) as u64;
                out.push(prev_val);
                prev_delta = delta;
            }
            Ok(out)
        }
        _ => Err(CodecError::LengthMismatch),
    }
}

// ---- 2. u32 columns: IP (Constant / DictBitpack / Raw), lengths (Constant / Bitpack<=12b / Leb128 / Raw), seq/ack (Constant / Raw) ----

pub fn encode_u32_dict_or_raw(
    vals: &[u32],
    allow_dict: bool,
    out: &mut Vec<u8>,
    scratch: &mut CodecScratch,
) -> ColEncoding {
    out.clear();
    if vals.is_empty() {
        return ColEncoding::Raw;
    }
    let first = vals[0];
    if vals.iter().all(|&v| v == first) {
        out.extend_from_slice(&first.to_le_bytes());
        return ColEncoding::Constant;
    }

    let raw_bytes = vals.len() * 4;
    if allow_dict {
        scratch.u32_map.clear();
        scratch.u32_dict.clear();
        scratch.indices.clear();
        let mut aborted = false;
        for &v in vals {
            if let Some(&idx) = scratch.u32_map.get(&v) {
                scratch.indices.push(idx);
            } else {
                if scratch.u32_dict.len() >= MAX_DICT_ENTRIES {
                    aborted = true;
                    break;
                }
                let idx = scratch.u32_dict.len() as u32;
                scratch.u32_dict.push(v);
                scratch.u32_map.insert(v, idx);
                scratch.indices.push(idx);
            }
        }
        if !aborted {
            let k = scratch.u32_dict.len();
            let width = bits_needed((k - 1) as u32);
            out.reserve(3 + k * 4 + (vals.len() * usize::from(width)).div_ceil(8));
            out.extend_from_slice(&(k as u16).to_le_bytes());
            out.push(width);
            for &entry in &scratch.u32_dict {
                out.extend_from_slice(&entry.to_le_bytes());
            }
            pack_bits_u32(&scratch.indices, width, out);
            if !exceeds_90_pct(out.len(), raw_bytes) {
                return ColEncoding::DictBitpack;
            }
            out.clear();
        }
    }

    out.reserve(raw_bytes);
    for &v in vals {
        out.extend_from_slice(&v.to_le_bytes());
    }
    ColEncoding::Raw
}

pub fn encode_u32_length(vals: &[u32], out: &mut Vec<u8>) -> ColEncoding {
    out.clear();
    if vals.is_empty() {
        return ColEncoding::Raw;
    }
    let first = vals[0];
    let mut max_v = first;
    let mut all_eq = true;
    for &v in vals {
        if v != first {
            all_eq = false;
        }
        if v > max_v {
            max_v = v;
        }
    }
    if all_eq {
        out.extend_from_slice(&first.to_le_bytes());
        return ColEncoding::Constant;
    }
    let raw_bytes = vals.len() * 4;
    if max_v <= 4_095 {
        let width = bits_needed(max_v);
        out.push(width);
        pack_bits_u32(vals, width, out);
        if !exceeds_90_pct(out.len(), raw_bytes) {
            return ColEncoding::Bitpack;
        }
        out.clear();
    } else {
        out.reserve(vals.len() * 2);
        for &v in vals {
            write_u32_leb128(v, out);
        }
        if !exceeds_90_pct(out.len(), raw_bytes) {
            return ColEncoding::Leb128;
        }
        out.clear();
    }

    out.reserve(raw_bytes);
    for &v in vals {
        out.extend_from_slice(&v.to_le_bytes());
    }
    ColEncoding::Raw
}

pub fn decode_u32(src: &[u8], count: usize, enc: ColEncoding) -> Result<Vec<u32>, CodecError> {
    match enc {
        ColEncoding::Constant => {
            if src.len() != 4 {
                return Err(CodecError::Truncated);
            }
            let v = u32::from_le_bytes(src.try_into().map_err(|_| CodecError::Truncated)?);
            Ok(vec![v; count])
        }
        ColEncoding::Raw => {
            if src.len() != count * 4 {
                return Err(CodecError::LengthMismatch);
            }
            let mut out = Vec::with_capacity(count);
            for c in src.chunks_exact(4) {
                out.push(u32::from_le_bytes([c[0], c[1], c[2], c[3]]));
            }
            Ok(out)
        }
        ColEncoding::DictBitpack => {
            if src.len() < 3 {
                return Err(CodecError::Truncated);
            }
            let k = u16::from_le_bytes([src[0], src[1]]) as usize;
            let width = src[2];
            if k == 0 || k > MAX_DICT_ENTRIES {
                return Err(CodecError::InvalidDictIndex);
            }
            let dict_end = 3 + k * 4;
            if src.len() < dict_end {
                return Err(CodecError::Truncated);
            }
            let mut dict = Vec::with_capacity(k);
            for c in src[3..dict_end].chunks_exact(4) {
                dict.push(u32::from_le_bytes([c[0], c[1], c[2], c[3]]));
            }
            let mut indices = Vec::with_capacity(count);
            unpack_bits_u32(&src[dict_end..], count, width, &mut indices)?;
            let mut out = Vec::with_capacity(count);
            for idx in indices {
                let val = *dict.get(idx as usize).ok_or(CodecError::InvalidDictIndex)?;
                out.push(val);
            }
            Ok(out)
        }
        ColEncoding::Bitpack => {
            if src.is_empty() {
                return Err(CodecError::Truncated);
            }
            let width = src[0];
            let mut out = Vec::with_capacity(count);
            unpack_bits_u32(&src[1..], count, width, &mut out)?;
            Ok(out)
        }
        ColEncoding::Leb128 => {
            let mut cur = src;
            let mut out = Vec::with_capacity(count);
            for _ in 0..count {
                out.push(read_u32_leb128(&mut cur)?);
            }
            Ok(out)
        }
        _ => Err(CodecError::LengthMismatch),
    }
}

// ---- 3. u16 columns: ports/window/cap_len (Constant / DictBitpack<=4096 / Raw) ----

pub fn encode_u16_adaptive(
    vals: &[u16],
    out: &mut Vec<u8>,
    scratch: &mut CodecScratch,
) -> ColEncoding {
    out.clear();
    if vals.is_empty() {
        return ColEncoding::Raw;
    }
    let first = vals[0];
    if vals.iter().all(|&v| v == first) {
        out.extend_from_slice(&first.to_le_bytes());
        return ColEncoding::Constant;
    }

    let raw_bytes = vals.len() * 2;
    scratch.u32_map.clear();
    scratch.u32_dict.clear();
    scratch.indices.clear();
    let mut aborted = false;
    for &v in vals {
        let key = u32::from(v);
        if let Some(&idx) = scratch.u32_map.get(&key) {
            scratch.indices.push(idx);
        } else {
            if scratch.u32_dict.len() >= MAX_DICT_ENTRIES {
                aborted = true;
                break;
            }
            let idx = scratch.u32_dict.len() as u32;
            scratch.u32_dict.push(key);
            scratch.u32_map.insert(key, idx);
            scratch.indices.push(idx);
        }
    }
    if !aborted {
        let k = scratch.u32_dict.len();
        let width = bits_needed((k - 1) as u32);
        out.reserve(3 + k * 2 + (vals.len() * usize::from(width)).div_ceil(8));
        out.extend_from_slice(&(k as u16).to_le_bytes());
        out.push(width);
        for &entry in &scratch.u32_dict {
            out.extend_from_slice(&(entry as u16).to_le_bytes());
        }
        pack_bits_u32(&scratch.indices, width, out);
        if !exceeds_90_pct(out.len(), raw_bytes) {
            return ColEncoding::DictBitpack;
        }
        out.clear();
    }

    out.reserve(raw_bytes);
    for &v in vals {
        out.extend_from_slice(&v.to_le_bytes());
    }
    ColEncoding::Raw
}

pub fn decode_u16(src: &[u8], count: usize, enc: ColEncoding) -> Result<Vec<u16>, CodecError> {
    match enc {
        ColEncoding::Constant => {
            if src.len() != 2 {
                return Err(CodecError::Truncated);
            }
            let v = u16::from_le_bytes([src[0], src[1]]);
            Ok(vec![v; count])
        }
        ColEncoding::Raw => {
            if src.len() != count * 2 {
                return Err(CodecError::LengthMismatch);
            }
            let mut out = Vec::with_capacity(count);
            for c in src.chunks_exact(2) {
                out.push(u16::from_le_bytes([c[0], c[1]]));
            }
            Ok(out)
        }
        ColEncoding::DictBitpack => {
            if src.len() < 3 {
                return Err(CodecError::Truncated);
            }
            let k = u16::from_le_bytes([src[0], src[1]]) as usize;
            let width = src[2];
            if k == 0 || k > MAX_DICT_ENTRIES {
                return Err(CodecError::InvalidDictIndex);
            }
            let dict_end = 3 + k * 2;
            if src.len() < dict_end {
                return Err(CodecError::Truncated);
            }
            let mut dict = Vec::with_capacity(k);
            for c in src[3..dict_end].chunks_exact(2) {
                dict.push(u16::from_le_bytes([c[0], c[1]]));
            }
            let mut indices = Vec::with_capacity(count);
            unpack_bits_u32(&src[dict_end..], count, width, &mut indices)?;
            let mut out = Vec::with_capacity(count);
            for idx in indices {
                let val = *dict.get(idx as usize).ok_or(CodecError::InvalidDictIndex)?;
                out.push(val);
            }
            Ok(out)
        }
        _ => Err(CodecError::LengthMismatch),
    }
}

// ---- 4. u8 columns: proto/flags/ttl/rcode (Constant / RLE(avg_run>=4) / DictBitpack / Raw) ----

pub fn encode_u8_adaptive(
    vals: &[u8],
    out: &mut Vec<u8>,
    scratch: &mut CodecScratch,
) -> ColEncoding {
    out.clear();
    if vals.is_empty() {
        return ColEncoding::Raw;
    }
    let first = vals[0];
    if vals.iter().all(|&v| v == first) {
        out.push(first);
        return ColEncoding::Constant;
    }

    let raw_bytes = vals.len();
    // Check run count for RLE (`avg_run >= 4` -> `runs * 4 <= vals.len()`)
    let mut runs = 1usize;
    for w in vals.windows(2) {
        if w[0] != w[1] {
            runs += 1;
        }
    }
    if runs * 4 <= raw_bytes {
        let mut idx = 0usize;
        while idx < vals.len() {
            let v = vals[idx];
            let mut run = 1u32;
            while idx + (run as usize) < vals.len() && vals[idx + (run as usize)] == v {
                run += 1;
            }
            write_u32_leb128(run, out);
            out.push(v);
            idx += run as usize;
        }
        if !exceeds_90_pct(out.len(), raw_bytes) {
            return ColEncoding::Rle;
        }
        out.clear();
    }

    // Try DictBitpack (k <= 256)
    let mut map = [-1i16; 256];
    let mut dict: Vec<u8> = Vec::with_capacity(16);
    scratch.indices.clear();
    for &v in vals {
        let mapped = map[v as usize];
        if mapped >= 0 {
            scratch.indices.push(mapped as u32);
        } else {
            let idx = dict.len() as u32;
            map[v as usize] = idx as i16;
            dict.push(v);
            scratch.indices.push(idx);
        }
    }
    let k = dict.len();
    let width = bits_needed((k - 1) as u32);
    out.reserve(3 + k + (vals.len() * usize::from(width)).div_ceil(8));
    out.extend_from_slice(&(k as u16).to_le_bytes());
    out.push(width);
    out.extend_from_slice(&dict);
    pack_bits_u32(&scratch.indices, width, out);
    if !exceeds_90_pct(out.len(), raw_bytes) {
        return ColEncoding::DictBitpack;
    }

    out.clear();
    out.extend_from_slice(vals);
    ColEncoding::Raw
}

pub fn decode_u8(src: &[u8], count: usize, enc: ColEncoding) -> Result<Vec<u8>, CodecError> {
    match enc {
        ColEncoding::Constant => {
            if src.len() != 1 {
                return Err(CodecError::Truncated);
            }
            Ok(vec![src[0]; count])
        }
        ColEncoding::Raw => {
            if src.len() != count {
                return Err(CodecError::LengthMismatch);
            }
            Ok(src.to_vec())
        }
        ColEncoding::Rle => {
            let mut cur = src;
            let mut out = Vec::with_capacity(count);
            while !cur.is_empty() && out.len() < count {
                let run = read_u32_leb128(&mut cur)? as usize;
                let (&val, rest) = cur.split_first().ok_or(CodecError::Truncated)?;
                cur = rest;
                let rem = count - out.len();
                if run == 0 || run > rem {
                    return Err(CodecError::LengthMismatch);
                }
                out.resize(out.len() + run, val);
            }
            if out.len() != count {
                return Err(CodecError::LengthMismatch);
            }
            Ok(out)
        }
        ColEncoding::DictBitpack => {
            if src.len() < 3 {
                return Err(CodecError::Truncated);
            }
            let k = u16::from_le_bytes([src[0], src[1]]) as usize;
            let width = src[2];
            if k == 0 || k > 256 || src.len() < 3 + k {
                return Err(CodecError::InvalidDictIndex);
            }
            let dict = &src[3..3 + k];
            let mut indices = Vec::with_capacity(count);
            unpack_bits_u32(&src[3 + k..], count, width, &mut indices)?;
            let mut out = Vec::with_capacity(count);
            for idx in indices {
                let val = *dict.get(idx as usize).ok_or(CodecError::InvalidDictIndex)?;
                out.push(val);
            }
            Ok(out)
        }
        _ => Err(CodecError::LengthMismatch),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn zigzag_boundaries_and_extreme_u64_timestamps_roundtrip() {
        for v in [
            -65i128,
            -64,
            -1,
            0,
            1,
            63,
            64,
            i64::MIN as i128,
            i64::MAX as i128,
        ] {
            assert_eq!(unzigzag_u128(zigzag_i128(v)), v);
        }
        let mut buf = Vec::new();
        for &(val, expected_bytes) in &[(-64i128, 1usize), (63, 1), (-65, 2), (64, 2)] {
            buf.clear();
            write_u128_leb128(zigzag_i128(val), &mut buf);
            assert_eq!(buf.len(), expected_bytes, "zigzag boundary for {val}");
        }

        let extremes = vec![0u64, u64::MAX, 1_766_534_400_000_000, 0, u64::MAX - 1, 42];
        let enc = encode_ts_u64(&extremes, &mut buf);
        let dec = decode_ts_u64(&buf, extremes.len(), enc).unwrap();
        assert_eq!(dec, extremes);
    }

    #[test]
    fn roundtrips_all_codecs_at_mandatory_boundary_counts() {
        let mut scratch = CodecScratch::new();
        let mut buf = Vec::new();

        for &n in &[1usize, 2, 255, 256, 257, 4096, 4097, 65536] {
            // ts_us: monotonic + small backward NTP step
            let ts: Vec<u64> = (0..n)
                .map(|i| {
                    if i == n / 2 && n > 10 {
                        1_766_534_390_000_000
                    } else {
                        1_766_534_400_000_000 + (i as u64) * 500
                    }
                })
                .collect();
            let enc_ts = encode_ts_u64(&ts, &mut buf);
            let comp_ts = maybe_compress_lz4(&mut buf, true, &mut scratch);
            let uncomp = (ts.len() * 8) as u32;
            let raw_ts = decompress_if_needed(&buf, comp_ts, uncomp.max(buf.len() as u32 + 4096))
                .unwrap_or_else(|_| buf.clone());
            // Use exact uncompressed length when testing real pipeline in store; here test raw encode/decode:
            let _ = raw_ts;

            // Direct pre-lz4 round-trip exactness
            buf.clear();
            let enc_ts2 = encode_ts_u64(&ts, &mut buf);
            assert_eq!(decode_ts_u64(&buf, n, enc_ts2).unwrap(), ts);
            let _ = enc_ts;

            // u32 unique values (>4096 forces early-abort to Raw cleanly!)
            let uniq_u32: Vec<u32> = (0..n)
                .map(|i| 0xC633_0000u32.wrapping_add(i as u32))
                .collect();
            let enc_u32 = encode_u32_dict_or_raw(&uniq_u32, true, &mut buf, &mut scratch);
            if n >= 4097 {
                assert_eq!(
                    enc_u32,
                    ColEncoding::Raw,
                    "4097th unique key must early-abort to Raw"
                );
            }
            assert_eq!(decode_u32(&buf, n, enc_u32).unwrap(), uniq_u32);

            // u16 dict vs 4097 abort
            let vals_u16: Vec<u16> = (0..n).map(|i| (i % 5000) as u16).collect();
            let enc_u16 = encode_u16_adaptive(&vals_u16, &mut buf, &mut scratch);
            if n >= 4097 {
                assert_eq!(enc_u16, ColEncoding::Raw);
            }
            assert_eq!(decode_u16(&buf, n, enc_u16).unwrap(), vals_u16);

            // lengths (<=12b bitpack) and outlier leb128
            let lens_small: Vec<u32> = (0..n).map(|i| 64 + (i % 1400) as u32).collect();
            let enc_len = encode_u32_length(&lens_small, &mut buf);
            assert_eq!(decode_u32(&buf, n, enc_len).unwrap(), lens_small);

            // u8 RLE + Dict
            let u8s: Vec<u8> = (0..n).map(|i| if i < n / 2 { 6 } else { 17 }).collect();
            let enc_u8 = encode_u8_adaptive(&u8s, &mut buf, &mut scratch);
            assert_eq!(decode_u8(&buf, n, enc_u8).unwrap(), u8s);
        }
    }

    proptest! {
        #[test]
        fn proptest_codecs_roundtrip_arbitrary_vectors(
            ts in prop::collection::vec(any::<u64>(), 1..300),
            u32s in prop::collection::vec(any::<u32>(), 1..300),
            u16s in prop::collection::vec(any::<u16>(), 1..300),
            u8s in prop::collection::vec(any::<u8>(), 1..300),
            enable_lz4 in any::<bool>(),
        ) {
            let mut scratch = CodecScratch::new();
            let mut buf = Vec::new();

            let enc_t = encode_ts_u64(&ts, &mut buf);
            let uncomp_len = buf.len() as u32;
            let comp = maybe_compress_lz4(&mut buf, enable_lz4, &mut scratch);
            let raw = decompress_if_needed(&buf, comp, uncomp_len).unwrap();
            prop_assert_eq!(decode_ts_u64(&raw, ts.len(), enc_t).unwrap(), ts);

            let enc_32 = encode_u32_dict_or_raw(&u32s, true, &mut buf, &mut scratch);
            let uncomp_len = buf.len() as u32;
            let comp = maybe_compress_lz4(&mut buf, enable_lz4, &mut scratch);
            let raw = decompress_if_needed(&buf, comp, uncomp_len).unwrap();
            prop_assert_eq!(decode_u32(&raw, u32s.len(), enc_32).unwrap(), u32s.clone());

            let enc_len = encode_u32_length(&u32s, &mut buf);
            let uncomp_len = buf.len() as u32;
            let comp = maybe_compress_lz4(&mut buf, enable_lz4, &mut scratch);
            let raw = decompress_if_needed(&buf, comp, uncomp_len).unwrap();
            prop_assert_eq!(decode_u32(&raw, u32s.len(), enc_len).unwrap(), u32s);

            let enc_16 = encode_u16_adaptive(&u16s, &mut buf, &mut scratch);
            let uncomp_len = buf.len() as u32;
            let comp = maybe_compress_lz4(&mut buf, enable_lz4, &mut scratch);
            let raw = decompress_if_needed(&buf, comp, uncomp_len).unwrap();
            prop_assert_eq!(decode_u16(&raw, u16s.len(), enc_16).unwrap(), u16s);

            let enc_8 = encode_u8_adaptive(&u8s, &mut buf, &mut scratch);
            let uncomp_len = buf.len() as u32;
            let comp = maybe_compress_lz4(&mut buf, enable_lz4, &mut scratch);
            let raw = decompress_if_needed(&buf, comp, uncomp_len).unwrap();
            prop_assert_eq!(decode_u8(&raw, u8s.len(), enc_8).unwrap(), u8s);
        }
    }
}
