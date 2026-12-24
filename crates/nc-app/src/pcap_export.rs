//! Streaming synthetic header-only classic libpcap exporter (`ADR-EXP-01`).
//!
//! Because NetChronos persists headers/`PacketMeta` only (zero L7 payloads and zero TCP option
//! blobs per `ADR-LEG-01`), `/api/v1/export.pcap` emits a minimal **synthetic** reconstruction
//! (`Ethernet zero MACs` + `IPv4` + `TCP/UDP` with zeroed checksums and original `orig_len = wire_len`).
//! NOT a bit-exact wire capture.

use nc_engine::store::ScannedRow;
use nc_parse::{PacketMeta, meta_flags};

pub const MAX_EXPORT_PACKETS: usize = 500_000;
pub const MAX_EXPORT_BYTES: usize = 128 * 1024 * 1024;
pub const PCAP_GLOBAL_HEADER_LEN: usize = 24;
pub const PCAP_RECORD_HEADER_LEN: usize = 16;

/// Encodes the 24-byte little-endian classic libpcap global header (`LINKTYPE_ETHERNET = 1`, `snaplen = 65535`).
pub fn encode_pcap_global_header() -> [u8; PCAP_GLOBAL_HEADER_LEN] {
    let mut hdr = [0u8; PCAP_GLOBAL_HEADER_LEN];
    hdr[0..4].copy_from_slice(&0xA1B2_C3D4u32.to_le_bytes()); // microsecond LE magic
    hdr[4..6].copy_from_slice(&2u16.to_le_bytes()); // version_major = 2
    hdr[6..8].copy_from_slice(&4u16.to_le_bytes()); // version_minor = 4
    // thiszone = 0, sigfigs = 0
    hdr[16..20].copy_from_slice(&65_535u32.to_le_bytes()); // snaplen = 65535
    hdr[20..24].copy_from_slice(&1u32.to_le_bytes()); // LINKTYPE_ETHERNET = 1
    hdr
}

/// Computes the exact synthetic pcap record byte length (`16 + frame_len`) for a `PacketMeta`.
#[inline]
pub fn synthetic_record_byte_len(meta: &PacketMeta) -> usize {
    let l2_len = if (meta.meta_flags & meta_flags::HAS_VLAN) != 0 && meta.vlan_id != 0 {
        18
    } else {
        14
    };
    let non_first_frag = (meta.meta_flags & meta_flags::NON_FIRST_FRAG) != 0;
    let l4_len = if non_first_frag {
        0
    } else {
        match meta.proto {
            6 => 20,
            17 => 8,
            _ => 0,
        }
    };
    PCAP_RECORD_HEADER_LEN + l2_len + 20 + l4_len
}

/// Appends one synthetic classic pcap record (`16B header + Ethernet/IPv4/L4 headers`) to `out`.
pub fn append_synthetic_pcap_record(row: &ScannedRow, out: &mut Vec<u8>) {
    let meta = &row.meta;
    let non_first_frag = (meta.meta_flags & meta_flags::NON_FIRST_FRAG) != 0;
    let l4_len: usize = if non_first_frag {
        0
    } else {
        match meta.proto {
            6 => 20,
            17 => 8,
            _ => 0,
        }
    };
    let has_vlan = (meta.meta_flags & meta_flags::HAS_VLAN) != 0 && meta.vlan_id != 0;
    let l2_len: usize = if has_vlan { 18 } else { 14 };
    let incl_len = (l2_len + 20 + l4_len) as u32;
    let orig_len = meta.wire_len.max(incl_len);

    let ts_sec = (meta.ts_us / 1_000_000) as u32;
    let ts_usec = (meta.ts_us % 1_000_000) as u32;
    out.extend_from_slice(&ts_sec.to_le_bytes());
    out.extend_from_slice(&ts_usec.to_le_bytes());
    out.extend_from_slice(&incl_len.to_le_bytes());
    out.extend_from_slice(&orig_len.to_le_bytes());

    // 1. Ethernet header (zero MACs; optional 802.1Q tag; 0x0800 IPv4)
    out.extend_from_slice(&[0u8; 12]);
    if has_vlan {
        out.extend_from_slice(&0x8100u16.to_be_bytes());
        out.extend_from_slice(&(meta.vlan_id & 0x0FFF).to_be_bytes());
    }
    out.extend_from_slice(&0x0800u16.to_be_bytes());

    // 2. IPv4 header (IHL=5 -> 20 bytes, zero checksum)
    let max_ip_len = (orig_len as usize).saturating_sub(l2_len).max(20 + l4_len);
    let ip_tot_len = (20u32 + l4_len as u32)
        .saturating_add(meta.payload_len)
        .min(max_ip_len as u32)
        .min(u32::from(u16::MAX)) as u16;
    let mut flags_frag = u16::from(meta.ip_flags & 0x07) << 13;
    if non_first_frag {
        flags_frag |= 1; // minimal non-zero fragment offset so parsers see non-first frag
    }
    out.push(0x45); // version=4, ihl=5
    out.push(0x00); // DSCP/ECN
    out.extend_from_slice(&ip_tot_len.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // identification = 0
    out.extend_from_slice(&flags_frag.to_be_bytes());
    out.push(meta.ttl);
    out.push(meta.proto);
    out.extend_from_slice(&0u16.to_be_bytes()); // zeroed checksum (ADR-EXP-01)
    out.extend_from_slice(&meta.src_ip.to_be_bytes());
    out.extend_from_slice(&meta.dst_ip.to_be_bytes());

    // 3. Synthetic L4 header
    if !non_first_frag {
        match meta.proto {
            6 => {
                out.extend_from_slice(&meta.src_port.to_be_bytes());
                out.extend_from_slice(&meta.dst_port.to_be_bytes());
                out.extend_from_slice(&meta.seq.to_be_bytes());
                out.extend_from_slice(&meta.ack.to_be_bytes());
                out.push(0x50); // data_offset = 5 (20B, no TCP options)
                out.push(meta.tcp_flags);
                out.extend_from_slice(&meta.window.to_be_bytes());
                out.extend_from_slice(&0u16.to_be_bytes()); // checksum = 0
                out.extend_from_slice(&0u16.to_be_bytes()); // urgent_ptr = 0
            }
            17 => {
                let udp_len = ip_tot_len.saturating_sub(20).max(8);
                out.extend_from_slice(&meta.src_port.to_be_bytes());
                out.extend_from_slice(&meta.dst_port.to_be_bytes());
                out.extend_from_slice(&udp_len.to_be_bytes());
                out.extend_from_slice(&0u16.to_be_bytes()); // checksum = 0
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nc_engine::capture::PcapReader;
    use nc_parse::{LinkType, ParseOutcome, parse_packet};
    use std::io::Write;

    #[test]
    fn synthetic_pcap_roundtrips_5_tuple_seq_flags_and_wire_len_through_pcap_reader() {
        let rows = vec![
            ScannedRow {
                meta: PacketMeta {
                    ts_us: 1_766_534_400_123_456,
                    wire_len: 1_474,
                    payload_len: 1_420,
                    src_ip: 0xC633_6401,
                    dst_ip: 0xCB00_7102,
                    seq: 0x1122_3344,
                    ack: 0x5566_7788,
                    cap_len: 74,
                    src_port: 54_321,
                    dst_port: 443,
                    window: 64_240,
                    vlan_id: 0,
                    proto: 6,
                    tcp_flags: 0x18, // PSH|ACK
                    ttl: 64,
                    meta_flags: 0,
                    dns_rcode: 0,
                    ip_flags: 0x02,
                },
                flow_id: 1,
                derived_flags: 0,
            },
            ScannedRow {
                meta: PacketMeta {
                    ts_us: 1_766_534_401_000_005,
                    wire_len: 106,
                    payload_len: 64,
                    src_ip: 0xC633_6402,
                    dst_ip: 0xCB00_7103,
                    seq: 0,
                    ack: 0,
                    cap_len: 42,
                    src_port: 53_000,
                    dst_port: 8080,
                    window: 0,
                    vlan_id: 0,
                    proto: 17,
                    tcp_flags: 0,
                    ttl: 58,
                    meta_flags: 0,
                    dns_rcode: 0,
                    ip_flags: 0,
                },
                flow_id: 2,
                derived_flags: 0,
            },
        ];

        let mut bytes = Vec::new();
        bytes.extend_from_slice(&encode_pcap_global_header());
        for r in &rows {
            append_synthetic_pcap_record(r, &mut bytes);
        }

        let path = std::env::temp_dir().join(format!("nc_export_test_{}.pcap", std::process::id()));
        {
            let mut f = std::fs::File::create(&path).unwrap();
            f.write_all(&bytes).unwrap();
        }

        let mut reader = PcapReader::open(&path).unwrap();
        assert_eq!(reader.header().link_type, LinkType::Ethernet);
        let mut parsed = Vec::new();
        while let Some(pkt) = reader.next_packet().unwrap() {
            if let ParseOutcome::Parsed(m) =
                parse_packet(pkt.ts_us, pkt.wire_len, LinkType::Ethernet, pkt.data)
            {
                parsed.push(m);
            }
        }
        let _ = std::fs::remove_file(&path);

        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].ts_us, rows[0].meta.ts_us);
        assert_eq!(parsed[0].wire_len, rows[0].meta.wire_len);
        assert_eq!(parsed[0].src_ip, rows[0].meta.src_ip);
        assert_eq!(parsed[0].dst_ip, rows[0].meta.dst_ip);
        assert_eq!(parsed[0].src_port, rows[0].meta.src_port);
        assert_eq!(parsed[0].dst_port, rows[0].meta.dst_port);
        assert_eq!(parsed[0].seq, rows[0].meta.seq);
        assert_eq!(parsed[0].ack, rows[0].meta.ack);
        assert_eq!(parsed[0].tcp_flags, rows[0].meta.tcp_flags);
        assert_eq!(parsed[0].window, rows[0].meta.window);
        assert_eq!(parsed[1].proto, 17);
        assert_eq!(parsed[1].wire_len, 106);
        assert_eq!(parsed[1].dst_port, 8080);
    }
}
