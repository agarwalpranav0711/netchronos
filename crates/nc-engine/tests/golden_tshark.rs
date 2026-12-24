//! Golden differential test comparing `nc-parse` + `PcapReader` against
//! committed `tshark -T fields` `.tsv` snapshots (`testdata/golden/*.tsv`).
//!
//! Runs purely in Rust with zero runtime `tshark` dependency (passes on Windows
//! and Linux). Regenerate snapshots in WSL2 via `scripts/regen_golden.sh`.
//!
//! Documented intentional divergences vs `tshark 3.6.2`:
//! 1. `tshark` omits `dns.flags.rcode` on DNS queries (`QR=0`), emitting it only on
//!    responses (`QR=1`), whereas `nc-parse` populates `dns_rcode` on all DNS packets.
//! 2. `tshark` omits `ip.*`/`l4.*` fields on truncated/malformed frames (frames 9 & 10
//!    of `synth_mixed.pcap`); `nc-parse` explicitly classifies these as
//!    `Malformed(IpTotalLenBelowHeader)` and `Truncated(Ipv4Header)`.

use nc_engine::capture::PcapReader;
use nc_engine::flow::{FlowTable, derived_flags};
use nc_parse::{
    DnsMeta, ParseOutcome, TcpOpts, meta_flags, parse_packet_full, parse_packet_with_dns,
};
use std::net::Ipv4Addr;
use std::path::PathBuf;

fn repo_path(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel)
}

fn format_ipv4(ip: u32) -> String {
    Ipv4Addr::from(ip).to_string()
}

fn verify_against_golden_tsv(pcap_rel: &str, tsv_rel: &str) {
    let mut reader = PcapReader::open(repo_path(pcap_rel)).expect("open pcap");
    let link_type = reader.header().link_type;

    let tsv = std::fs::read_to_string(repo_path(tsv_rel)).expect("read golden tsv");
    let mut lines = tsv.lines();
    let header = lines.next().expect("tsv header");
    assert!(header.starts_with("frame.number\tframe.len\tframe.cap_len\t"));

    let mut frame_idx = 0usize;
    while let Some(pkt) = reader.next_packet().expect("read pkt") {
        frame_idx += 1;
        let row = lines
            .next()
            .unwrap_or_else(|| panic!("missing golden row for frame {frame_idx}"));
        let cols: Vec<&str> = row.split('\t').collect();
        assert_eq!(
            cols.len(),
            19,
            "unexpected column count at frame {frame_idx}"
        );

        assert_eq!(cols[0].parse::<usize>().unwrap(), frame_idx);
        assert_eq!(cols[1].parse::<u32>().unwrap(), pkt.wire_len);
        assert_eq!(cols[2].parse::<usize>().unwrap(), pkt.data.len());

        let mut dns_out: Option<DnsMeta> = None;
        let outcome =
            parse_packet_with_dns(pkt.ts_us, pkt.wire_len, link_type, pkt.data, &mut dns_out);

        match outcome {
            ParseOutcome::Parsed(meta) => {
                // vlan.id
                if cols[3].is_empty() {
                    assert_eq!(meta.meta_flags & meta_flags::HAS_VLAN, 0);
                } else {
                    assert_ne!(meta.meta_flags & meta_flags::HAS_VLAN, 0);
                    assert_eq!(cols[3].parse::<u16>().unwrap(), meta.vlan_id);
                }

                // IPv4 fields
                assert_eq!(cols[4], format_ipv4(meta.src_ip));
                assert_eq!(cols[5], format_ipv4(meta.dst_ip));
                assert_eq!(cols[6].parse::<u8>().unwrap(), meta.ttl);
                assert_eq!(cols[7].parse::<u8>().unwrap(), meta.proto);

                let frag_off = cols[8].parse::<u16>().unwrap();
                if frag_off > 0 {
                    assert_ne!(meta.meta_flags & meta_flags::NON_FIRST_FRAG, 0);
                    assert!(cols[9].is_empty() && cols[15].is_empty());
                    continue;
                }

                match meta.proto {
                    6 => {
                        assert_eq!(cols[9].parse::<u16>().unwrap(), meta.src_port);
                        assert_eq!(cols[10].parse::<u16>().unwrap(), meta.dst_port);
                        assert_eq!(cols[11].parse::<u32>().unwrap(), meta.seq);
                        assert_eq!(cols[12].parse::<u32>().unwrap(), meta.ack);
                        let expected_flags =
                            u8::from_str_radix(cols[13].trim_start_matches("0x"), 16).unwrap();
                        assert_eq!(expected_flags, meta.tcp_flags);
                        assert_eq!(cols[14].parse::<u16>().unwrap(), meta.window);
                    }
                    17 => {
                        assert_eq!(cols[15].parse::<u16>().unwrap(), meta.src_port);
                        assert_eq!(cols[16].parse::<u16>().unwrap(), meta.dst_port);
                        if !cols[17].is_empty() {
                            let dns = dns_out.expect("expected DnsMeta for tshark DNS frame");
                            assert_eq!(cols[17].as_bytes(), dns.qname_bytes());
                            if !cols[18].is_empty() {
                                assert_eq!(cols[18].parse::<u8>().unwrap(), meta.dns_rcode);
                            }
                        }
                    }
                    _ => unreachable!("unexpected parsed proto {}", meta.proto),
                }
            }
            ParseOutcome::Ignored(_) | ParseOutcome::Truncated(_) | ParseOutcome::Malformed(_) => {
                // Non-IPv4 / truncated / malformed frames produce blank L4/IPv4 in tshark golden.
                assert!(
                    cols[4].is_empty(),
                    "frame {frame_idx} had unexpected ip.src in tshark"
                );
            }
        }
    }

    assert!(lines.next().is_none(), "extra rows in golden tsv");
}

#[test]
fn nc_parse_matches_tshark_golden_snapshots() {
    verify_against_golden_tsv(
        "testdata/synth_mixed.pcap",
        "testdata/golden/synth_mixed.tsv",
    );
    verify_against_golden_tsv(
        "testdata/synth_sll2_be_nano.pcap",
        "testdata/golden/synth_sll2_be_nano.tsv",
    );
}

#[test]
fn tshark_flow_analysis_matches_golden_flags() {
    let mut reader = PcapReader::open(repo_path("testdata/synth_tcp_analysis.pcap")).unwrap();
    let lt = reader.header().link_type;
    let tsv =
        std::fs::read_to_string(repo_path("testdata/golden/synth_tcp_analysis_flags.tsv")).unwrap();
    let mut lines = tsv.lines();
    let _header = lines.next().unwrap();

    let mut ft = FlowTable::new();
    let mut nc_counts = [0u32; 6]; // [any_retx, fast_retx, spurious, ooo, dup_ack, keepalive]
    let mut ts_counts = [0u32; 6];

    let mut frame_idx = 0usize;
    while let Some(pkt) = reader.next_packet().unwrap() {
        frame_idx += 1;
        let row = lines
            .next()
            .unwrap_or_else(|| panic!("missing row for frame {frame_idx}"));
        let cols: Vec<&str> = row.split('\t').collect();
        assert_eq!(cols.len(), 11, "unexpected cols at frame {frame_idx}");

        let mut dns = None;
        let mut opts = TcpOpts::default();
        let ParseOutcome::Parsed(meta) =
            parse_packet_full(pkt.ts_us, pkt.wire_len, lt, pkt.data, &mut dns, &mut opts)
        else {
            panic!("frame {frame_idx} failed parse");
        };
        let out = ft.process(&meta, &opts);
        let df = out.derived_flags;

        let nc_retx = (df & derived_flags::ANY_RETX_MASK) != 0;
        let nc_fast = (df & derived_flags::FAST_RETX) != 0;
        let nc_spur = (df & derived_flags::SPURIOUS) != 0;
        let nc_ooo = (df & derived_flags::OOO) != 0;
        let nc_dupack = (df & derived_flags::DUP_ACK) != 0;
        let nc_ka = (df & derived_flags::KEEPALIVE) != 0;

        let ts_retx = !cols[4].is_empty();
        let ts_fast = !cols[5].is_empty();
        let ts_spur = !cols[6].is_empty();
        let ts_ooo = !cols[7].is_empty();
        let ts_dupack = !cols[8].is_empty();
        let ts_ka = !cols[9].is_empty() || !cols[10].is_empty();

        assert_eq!(nc_retx, ts_retx, "frame {frame_idx} retx mismatch");
        assert_eq!(nc_fast, ts_fast, "frame {frame_idx} fast_retx mismatch");
        assert_eq!(nc_spur, ts_spur, "frame {frame_idx} spurious mismatch");
        assert_eq!(nc_ooo, ts_ooo, "frame {frame_idx} ooo mismatch");
        assert_eq!(nc_dupack, ts_dupack, "frame {frame_idx} dup_ack mismatch");
        assert_eq!(nc_ka, ts_ka, "frame {frame_idx} keepalive mismatch");

        nc_counts[0] += u32::from(nc_retx);
        nc_counts[1] += u32::from(nc_fast);
        nc_counts[2] += u32::from(nc_spur);
        nc_counts[3] += u32::from(nc_ooo);
        nc_counts[4] += u32::from(nc_dupack);
        nc_counts[5] += u32::from(nc_ka);

        ts_counts[0] += u32::from(ts_retx);
        ts_counts[1] += u32::from(ts_fast);
        ts_counts[2] += u32::from(ts_spur);
        ts_counts[3] += u32::from(ts_ooo);
        ts_counts[4] += u32::from(ts_dupack);
        ts_counts[5] += u32::from(ts_ka);
    }

    assert!(lines.next().is_none());
    assert_eq!(nc_counts, [3, 1, 1, 1, 2, 2]);
    assert_eq!(nc_counts, ts_counts);

    // Also verify synth_mixed.pcap has zero false-positive flags
    let mut mixed = PcapReader::open(repo_path("testdata/synth_mixed.pcap")).unwrap();
    let m_lt = mixed.header().link_type;
    let mut ft2 = FlowTable::new();
    while let Some(pkt) = mixed.next_packet().unwrap() {
        let mut dns = None;
        let mut opts = TcpOpts::default();
        if let ParseOutcome::Parsed(meta) =
            parse_packet_full(pkt.ts_us, pkt.wire_len, m_lt, pkt.data, &mut dns, &mut opts)
        {
            let out = ft2.process(&meta, &opts);
            assert_eq!(out.derived_flags, 0);
        }
    }
}
