//! Integration test verifying `PcapReader` + `nc_parse::parse_packet` on synthetic `.pcap` fixtures.

use nc_engine::capture::{Endianness, PcapReader};
use nc_parse::{
    IgnoredProto, LinkType, ParseCounters, ParseError, ParseOutcome, TruncatedAt, meta_flags,
    parse_packet,
};
use std::path::PathBuf;

fn testdata_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("testdata")
        .join(name)
}

#[test]
fn replays_synthetic_mixed_pcap_with_exact_outcomes() {
    let mut reader = PcapReader::open(testdata_path("synth_mixed.pcap")).expect("open synth_mixed");
    assert_eq!(reader.header().endianness, Endianness::Little);
    assert!(!reader.header().nanosecond);
    assert_eq!(reader.header().link_type, LinkType::Ethernet);

    let link_type = reader.header().link_type;
    let mut counters = ParseCounters::default();
    let mut truncated_wire_payload = None;
    while let Some(pkt) = reader.next_packet().expect("read packet") {
        let outcome = parse_packet(pkt.ts_us, pkt.wire_len, link_type, pkt.data);
        if let ParseOutcome::Parsed(meta) = outcome
            && (meta.meta_flags & meta_flags::CAP_TRUNCATED) != 0
        {
            truncated_wire_payload = Some(meta.payload_len);
        }
        counters.record(&outcome);
    }

    assert_eq!(counters.total_read, 10);
    assert_eq!(counters.parsed_ok, 6);
    assert_eq!(counters.ignored_total(), 2);
    assert_eq!(counters.ignored[IgnoredProto::Arp as usize], 1);
    assert_eq!(counters.ignored[IgnoredProto::Ipv6 as usize], 1);
    assert_eq!(counters.truncated_total(), 1);
    assert_eq!(counters.truncated[TruncatedAt::Ipv4Header as usize], 1);
    assert_eq!(counters.malformed_total(), 1);
    assert_eq!(
        counters.malformed[ParseError::IpTotalLenBelowHeader as usize],
        1
    );
    assert_eq!(truncated_wire_payload, Some(1460));
}

#[test]
fn replays_big_endian_nanosecond_sll2_pcap() {
    let mut reader = PcapReader::open(testdata_path("synth_sll2_be_nano.pcap"))
        .expect("open synth_sll2_be_nano");
    assert_eq!(reader.header().endianness, Endianness::Big);
    assert!(reader.header().nanosecond);
    assert_eq!(reader.header().link_type, LinkType::LinuxSll2);

    let link_type = reader.header().link_type;
    let mut counters = ParseCounters::default();
    let mut timestamps = Vec::new();
    while let Some(pkt) = reader.next_packet().expect("read packet") {
        timestamps.push(pkt.ts_us);
        let outcome = parse_packet(pkt.ts_us, pkt.wire_len, link_type, pkt.data);
        counters.record(&outcome);
    }

    assert_eq!(counters.total_read, 2);
    assert_eq!(counters.parsed_ok, 2);
    assert_eq!(
        timestamps,
        vec![1_700_000_001_123_456, 1_700_000_001_234_567]
    );
}
