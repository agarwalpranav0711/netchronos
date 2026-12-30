//! Byte-for-byte parity test between `docs/storage-format.md` and real `.nchr` v1 files.

use nc_engine::store::codec::{ColEncoding, CompressionCodec};
use nc_engine::store::{BlockBuilder, SegmentWriter};
use nc_parse::{PacketMeta, meta_flags};
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

const SPEC_MD: &str = include_str!("../../../docs/storage-format.md");

static SEQ: AtomicU64 = AtomicU64::new(0);

#[test]
fn storage_format_doc_matches_encoded_nchr_v1_byte_for_byte() {
    // 1) Confirm key documented offsets, magics, and sizes exist in docs/storage-format.md.
    for needle in [
        "\"NCHR\"",
        "\"NBLK\"",
        "\"FOOT\"",
        "\"NHCE\"",
        "0x00",
        "0x04",
        "0x18",
        "0x1C",
        "0x3C",
        "header_crc32c",
        "dir_crc32c",
        "preamble_crc32c",
        "col_crc32c",
        "footer_crc32c",
        "trailer_crc32c",
        "65_536",
        "48 B",
        "56 B",
        "32 B",
        "24 B",
    ] {
        assert!(
            SPEC_MD.contains(needle),
            "docs/storage-format.md missing documented spec token: {needle}"
        );
    }

    // 2) Encode a multi-block .nchr v1 file through SegmentWriter.
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let path =
        std::env::temp_dir().join(format!("nc_spec_parity_{}_{id}.nchr", std::process::id()));
    {
        let mut w = SegmentWriter::create(&path).expect("create segment");
        let mut b = BlockBuilder::new();
        for blk in 0..2u64 {
            for r in 0..17u64 {
                let ts = 1_766_534_400_000_000 + blk * 1_000_000 + r * 5_000;
                let meta = PacketMeta {
                    ts_us: ts,
                    wire_len: 120 + (r as u32) * 10,
                    payload_len: 66 + (r as u32) * 10,
                    src_ip: u32::from_be_bytes([198, 51, 100, (r % 5) as u8 + 1]),
                    dst_ip: u32::from_be_bytes([192, 0, 2, 10]),
                    seq: 1000 + r as u32 * 64,
                    ack: 5001,
                    src_port: 40_000 + r as u16,
                    dst_port: 443,
                    window: 64240,
                    cap_len: 74,
                    vlan_id: 0,
                    proto: 6,
                    tcp_flags: if r == 0 { 0x02 } else { 0x18 },
                    ip_flags: 0x40,
                    meta_flags: meta_flags::IS_DNS,
                    ttl: 64,
                    dns_rcode: 0,
                };
                b.push(&meta, (r as u32 % 4) + 1, if r == 3 { 1 } else { 0 });
            }
            w.flush_block(&mut b).expect("flush block");
        }
        w.seal().expect("seal segment");
    }

    let raw = fs::read(&path).expect("read .nchr bytes");
    let _ = fs::remove_file(&path);

    // 3) Decode from scratch using ONLY the offsets documented in docs/storage-format.md.
    // FileHeader (64 bytes at 0x00)
    assert!(raw.len() >= 64 + 32);
    assert_eq!(&raw[0x00..0x04], b"NCHR");
    assert_eq!(u16::from_le_bytes([raw[0x04], raw[0x05]]), 1);
    assert_eq!(u16::from_le_bytes([raw[0x06], raw[0x07]]), 64);
    let seg_id = u64::from_le_bytes(raw[0x08..0x10].try_into().unwrap());
    assert!(seg_id >= 1);
    assert_eq!(u64::from_le_bytes(raw[0x10..0x18].try_into().unwrap()), 0);
    assert_eq!(u32::from_le_bytes(raw[0x18..0x1C].try_into().unwrap()), 0);
    assert_eq!(u16::from_le_bytes([raw[0x1C], raw[0x1D]]), 1);
    assert_eq!(u16::from_le_bytes([raw[0x1E], raw[0x1F]]), 16);
    assert!(raw[0x20..0x3C].iter().all(|&x| x == 0));
    let hdr_crc = u32::from_le_bytes(raw[0x3C..0x40].try_into().unwrap());
    assert_eq!(crc32c::crc32c(&raw[0x00..0x3C]), hdr_crc);

    // Trailer (32 bytes at EOF - 32)
    let tr = &raw[raw.len() - 32..];
    assert_eq!(&tr[28..32], b"NHCE");
    let tr_crc = u32::from_le_bytes(tr[24..28].try_into().unwrap());
    assert_eq!(crc32c::crc32c(&tr[0..24]), tr_crc);
    let footer_offset = u64::from_le_bytes(tr[0..8].try_into().unwrap()) as usize;
    let footer_len = u64::from_le_bytes(tr[8..16].try_into().unwrap()) as usize;
    let tr_block_count = u32::from_le_bytes(tr[16..20].try_into().unwrap());
    assert_eq!(tr_block_count, 2);
    assert_eq!(footer_offset + footer_len + 32, raw.len());
    assert_eq!(footer_offset % 8, 0);

    // Blocks (starting at 0x40 up to footer_offset)
    let mut cursor = 64usize;
    let mut decoded_blocks = 0u32;
    while cursor < footer_offset {
        assert_eq!(cursor % 8, 0, "block offset {cursor} must be 8B aligned");
        let pre = &raw[cursor..cursor + 64];
        assert_eq!(&pre[0x00..0x04], b"NBLK");
        let body_padded_len = u32::from_le_bytes(pre[0x04..0x08].try_into().unwrap()) as usize;
        let pkt_count = u32::from_le_bytes(pre[0x08..0x0C].try_into().unwrap());
        let col_count = u16::from_le_bytes([pre[0x0C], pre[0x0D]]) as usize;
        let dir_crc = u32::from_le_bytes(pre[0x38..0x3C].try_into().unwrap());
        let pre_crc = u32::from_le_bytes(pre[0x3C..0x40].try_into().unwrap());
        assert_eq!(crc32c::crc32c(&pre[0x00..0x3C]), pre_crc);
        assert_eq!(pkt_count, 17);
        assert_eq!(col_count, 18);
        assert_eq!((64 + body_padded_len) % 8, 0);

        let blk = &raw[cursor..cursor + 64 + body_padded_len];
        let dir_len = col_count * 24;
        let dir = &blk[64..64 + dir_len];
        assert_eq!(crc32c::crc32c(dir), dir_crc);

        for (expected_col_id, entry) in dir.as_chunks::<24>().0.iter().enumerate() {
            let col_id = u16::from_le_bytes([entry[0], entry[1]]);
            assert_eq!(col_id as usize, expected_col_id);
            assert!(ColEncoding::from_u8(entry[2]).is_some());
            assert!(CompressionCodec::from_u8(entry[3]).is_some());
            let off = u32::from_le_bytes(entry[4..8].try_into().unwrap()) as usize;
            let clen = u32::from_le_bytes(entry[8..12].try_into().unwrap()) as usize;
            let ccrc = u32::from_le_bytes(entry[16..20].try_into().unwrap());
            assert_eq!(off % 8, 0);
            assert_eq!(crc32c::crc32c(&blk[off..off + clen]), ccrc);
            assert_eq!(&entry[20..24], &[0, 0, 0, 0]);
        }

        cursor += 64 + body_padded_len;
        decoded_blocks += 1;
    }
    assert_eq!(cursor, footer_offset);
    assert_eq!(decoded_blocks, 2);

    // Footer (48B header + 2*56B entries + 8B tail)
    let foot = &raw[footer_offset..footer_offset + footer_len];
    assert_eq!(&foot[0..4], b"FOOT");
    assert_eq!(u32::from_le_bytes(foot[4..8].try_into().unwrap()), 2);
    assert_eq!(u64::from_le_bytes(foot[8..16].try_into().unwrap()), 34);
    assert_eq!(u32::from_le_bytes(foot[36..40].try_into().unwrap()), 56);
    assert_eq!(foot.len(), 48 + 2 * 56 + 8);
    let foot_crc = u32::from_le_bytes(foot[foot.len() - 8..foot.len() - 4].try_into().unwrap());
    assert_eq!(crc32c::crc32c(&foot[..foot.len() - 8]), foot_crc);
}
