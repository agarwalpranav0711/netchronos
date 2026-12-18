//! Day-2 parser tests: D03 byte-verified vectors, D09 malformed cases 01-12,
//! multi-DLT link dispatch, BIG TCP rule, and proptest fuzz safety.

use nc_parse::{
    IgnoredProto, LinkType, ParseCounters, ParseError, ParseOutcome, TruncatedAt, meta_flags,
    parse_packet,
};
use proptest::prelude::*;

/// D03 Vector 1: Ethernet II (14B) + IPv4 (20B) + TCP SYN w/ 20B Options (40B) = 74B.
const VEC_ETH_IPV4_TCP_SYN: [u8; 74] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00, 0x45, 0x00,
    0x00, 0x3c, 0x1c, 0x46, 0x40, 0x00, 0x40, 0x06, 0x26, 0x8f, 0xc0, 0xa8, 0x01, 0x64, 0x5d, 0xb8,
    0xd8, 0x22, 0xd4, 0x31, 0x01, 0xbb, 0x11, 0x22, 0x33, 0x44, 0x00, 0x00, 0x00, 0x00, 0xa0, 0x02,
    0xfa, 0xf0, 0xd2, 0x28, 0x00, 0x00, 0x02, 0x04, 0x05, 0xb4, 0x04, 0x02, 0x08, 0x0a, 0x12, 0x34,
    0x56, 0x78, 0x00, 0x00, 0x00, 0x00, 0x01, 0x03, 0x03, 0x07,
];

/// D03 Vector 2: Eth (14B) + 802.1Q VID=100 (4B) + IPv4 (20B) + UDP (8B) + DNS (49B) = 95B.
const VEC_ETH_VLAN_IPV4_UDP_DNS_PTR: [u8; 95] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x81, 0x00, 0x60, 0x64,
    0x08, 0x00, 0x45, 0x00, 0x00, 0x4d, 0xab, 0xcd, 0x40, 0x00, 0x3a, 0x11, 0xc2, 0xb6, 0x08, 0x08,
    0x08, 0x08, 0xc0, 0xa8, 0x01, 0x64, 0x00, 0x35, 0xd4, 0x32, 0x00, 0x39, 0x61, 0xef, 0x12, 0x34,
    0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x03, 0x77, 0x77, 0x77, 0x07, 0x65,
    0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x01, 0x00, 0x01, 0xc0,
    0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x04, 0x5d, 0xb8, 0xd8, 0x22,
];

/// D03 Vector 3A: Snaplen-truncated TCP ACK segment (caplen=62, wire_len=1514).
const VEC_TRUNCATED_TCP_DATA: [u8; 62] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00, 0x45, 0x00,
    0x05, 0xdc, 0x00, 0x01, 0x40, 0x00, 0x40, 0x06, 0x3d, 0x34, 0xc0, 0xa8, 0x01, 0x64, 0x5d, 0xb8,
    0xd8, 0x22, 0xd4, 0x31, 0x01, 0xbb, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x65, 0x50, 0x10,
    0xfa, 0xf0, 0xaa, 0xbb, 0x00, 0x00, 0x47, 0x45, 0x54, 0x20, 0x2f, 0x20, 0x48, 0x54,
];

/// D03 Vector 3B: Malformed TCP option Kind=2, Len=0 (infinite-loop trap).
const VEC_MALFORMED_TCP_OPT_ZERO_LEN: [u8; 58] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00, 0x45, 0x00,
    0x00, 0x2c, 0x1c, 0x46, 0x40, 0x00, 0x40, 0x06, 0x26, 0x9f, 0xc0, 0xa8, 0x01, 0x64, 0x5d, 0xb8,
    0xd8, 0x22, 0xd4, 0x31, 0x01, 0xbb, 0x11, 0x22, 0x33, 0x44, 0x00, 0x00, 0x00, 0x00, 0x60, 0x02,
    0xfa, 0xf0, 0x91, 0xb1, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00,
];

fn eth_ipv4_tcp_base() -> Vec<u8> {
    let mut v = vec![0u8; 54];
    v[12] = 0x08;
    v[13] = 0x00;
    v[14] = 0x45; // v4, ihl=5
    v[16..18].copy_from_slice(&40u16.to_be_bytes());
    v[22] = 64; // ttl
    v[23] = 6; // TCP
    v[26..30].copy_from_slice(&[192, 0, 2, 10]);
    v[30..34].copy_from_slice(&[198, 51, 100, 20]);
    v[34..36].copy_from_slice(&50000u16.to_be_bytes());
    v[36..38].copy_from_slice(&443u16.to_be_bytes());
    v[46] = 0x50; // doff=5
    v[47] = 0x10; // ACK
    v
}

#[test]
fn d03_vectors_match_expected_fields() {
    // Vector 1: TCP SYN w/ options
    let ParseOutcome::Parsed(m1) =
        parse_packet(1000, 74, LinkType::Ethernet, &VEC_ETH_IPV4_TCP_SYN)
    else {
        panic!("expected Parsed for VEC_ETH_IPV4_TCP_SYN");
    };
    assert_eq!(m1.proto, 6);
    assert_eq!(m1.src_ip, u32::from_be_bytes([192, 168, 1, 100]));
    assert_eq!(m1.dst_ip, u32::from_be_bytes([93, 184, 216, 34]));
    assert_eq!(m1.src_port, 54321);
    assert_eq!(m1.dst_port, 443);
    assert_eq!(m1.tcp_flags, 0x02);
    assert_eq!(m1.seq, 0x1122_3344);
    assert_eq!(m1.ack, 0);
    assert_eq!(m1.window, 64240);
    assert_eq!(m1.payload_len, 0);
    assert_eq!(m1.ttl, 64);

    // Vector 2: 802.1Q VLAN + UDP + DNS payload
    let ParseOutcome::Parsed(m2) =
        parse_packet(2000, 95, LinkType::Ethernet, &VEC_ETH_VLAN_IPV4_UDP_DNS_PTR)
    else {
        panic!("expected Parsed for VEC_ETH_VLAN_IPV4_UDP_DNS_PTR");
    };
    assert_ne!(m2.meta_flags & meta_flags::HAS_VLAN, 0);
    assert_ne!(m2.meta_flags & meta_flags::IS_DNS, 0);
    assert_eq!(m2.vlan_id, 100);
    assert_eq!(m2.proto, 17);
    assert_eq!(m2.src_port, 53);
    assert_eq!(m2.dst_port, 54322);
    assert_eq!(m2.payload_len, 49);

    // Vector 3A: Truncated capture still yields WIRE payload_len = 1460
    let ParseOutcome::Parsed(m3a) =
        parse_packet(3000, 1514, LinkType::Ethernet, &VEC_TRUNCATED_TCP_DATA)
    else {
        panic!("expected Parsed for VEC_TRUNCATED_TCP_DATA");
    };
    assert_ne!(m3a.meta_flags & meta_flags::CAP_TRUNCATED, 0);
    assert_eq!(m3a.cap_len, 62);
    assert_eq!(m3a.payload_len, 1460);
    assert_eq!(m3a.tcp_flags, 0x10);

    // Vector 3B: Malformed TCP option len=0 terminates cleanly
    assert_eq!(
        parse_packet(
            4000,
            58,
            LinkType::Ethernet,
            &VEC_MALFORMED_TCP_OPT_ZERO_LEN
        ),
        ParseOutcome::Malformed(ParseError::MalformedTcpOption)
    );
}

#[test]
fn d09_malformed_matrix_cases_01_to_12() {
    // 01: empty & runt Ethernet vs snaplen truncated link
    assert_eq!(
        parse_packet(1000, 13, LinkType::Ethernet, &[0u8; 0]),
        ParseOutcome::Malformed(ParseError::WireTooShortLink)
    );
    assert_eq!(
        parse_packet(1000, 13, LinkType::Ethernet, &[0u8; 13]),
        ParseOutcome::Malformed(ParseError::WireTooShortLink)
    );
    assert_eq!(
        parse_packet(1000, 60, LinkType::Ethernet, &[0u8; 13]),
        ParseOutcome::Truncated(TruncatedAt::LinkHeader)
    );

    // 02: IEEE 802.3 length frame (ethertype = 60 <= 0x05DC)
    let mut len_frame = [0u8; 74];
    len_frame[12..14].copy_from_slice(&60u16.to_be_bytes());
    assert_eq!(
        parse_packet(1000, 74, LinkType::Ethernet, &len_frame),
        ParseOutcome::Ignored(IgnoredProto::Ieee8023LengthFrame)
    );

    // 03: triple-stacked VLAN exceeds depth 2
    let mut triple_vlan = vec![0u8; 64];
    triple_vlan[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
    triple_vlan[14..18].copy_from_slice(&[0x00, 0x0A, 0x88, 0xA8]);
    triple_vlan[18..22].copy_from_slice(&[0x00, 0x14, 0x81, 0x00]);
    triple_vlan[22..26].copy_from_slice(&[0x00, 0x1E, 0x08, 0x00]);
    assert_eq!(
        parse_packet(1000, 64, LinkType::Ethernet, &triple_vlan),
        ParseOutcome::Malformed(ParseError::VlanDepthExceeded)
    );

    // 04: single VLAN valid + truncated mid-tag
    let mut single_vlan = vec![0u8; 46];
    single_vlan[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
    single_vlan[14..16].copy_from_slice(&42u16.to_be_bytes());
    single_vlan[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
    single_vlan[18] = 0x45;
    single_vlan[20..22].copy_from_slice(&28u16.to_be_bytes());
    single_vlan[27] = 17; // UDP
    single_vlan[38..40].copy_from_slice(&1234u16.to_be_bytes());
    single_vlan[40..42].copy_from_slice(&5678u16.to_be_bytes());
    single_vlan[42..44].copy_from_slice(&8u16.to_be_bytes());
    let ParseOutcome::Parsed(v_meta) = parse_packet(1000, 46, LinkType::Ethernet, &single_vlan)
    else {
        panic!("expected Parsed VLAN UDP");
    };
    assert_eq!(v_meta.vlan_id, 42);
    assert_ne!(v_meta.meta_flags & meta_flags::HAS_VLAN, 0);
    assert_eq!(
        parse_packet(1000, 64, LinkType::Ethernet, &single_vlan[..16]),
        ParseOutcome::Truncated(TruncatedAt::LinkHeader)
    );

    // 05: bad IP version and IHL < 5
    let mut bad_ver = eth_ipv4_tcp_base();
    bad_ver[14] = 0x65;
    assert_eq!(
        parse_packet(1000, 54, LinkType::Ethernet, &bad_ver),
        ParseOutcome::Malformed(ParseError::BadIpVersion)
    );
    let mut bad_ihl = eth_ipv4_tcp_base();
    bad_ihl[14] = 0x44;
    assert_eq!(
        parse_packet(1000, 54, LinkType::Ethernet, &bad_ihl),
        ParseOutcome::Malformed(ParseError::BadIpHeaderLen)
    );

    // 06: IPv4 IHL=15 with 40B options (full vs truncated inside options)
    let mut ihl15 = vec![0u8; 94];
    ihl15[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    ihl15[14] = 0x4F; // ihl=15 (60B)
    ihl15[16..18].copy_from_slice(&80u16.to_be_bytes()); // 60B IP + 20B TCP
    ihl15[23] = 6;
    ihl15[74..76].copy_from_slice(&12345u16.to_be_bytes());
    ihl15[76..78].copy_from_slice(&80u16.to_be_bytes());
    ihl15[86] = 0x50;
    let ParseOutcome::Parsed(ihl15_meta) = parse_packet(1000, 94, LinkType::Ethernet, &ihl15)
    else {
        panic!("expected Parsed IHL=15");
    };
    assert_eq!(ihl15_meta.src_port, 12345);
    assert_eq!(ihl15_meta.dst_port, 80);
    assert_eq!(
        parse_packet(1000, 94, LinkType::Ethernet, &ihl15[..50]),
        ParseOutcome::Truncated(TruncatedAt::Ipv4Header)
    );

    // 07: ip_total_len underflow (<20) and exceeds wire
    let mut tot_under = eth_ipv4_tcp_base();
    tot_under[16..18].copy_from_slice(&10u16.to_be_bytes());
    assert_eq!(
        parse_packet(1000, 60, LinkType::Ethernet, &tot_under),
        ParseOutcome::Malformed(ParseError::IpTotalLenBelowHeader)
    );
    let mut tot_over = eth_ipv4_tcp_base();
    tot_over[16..18].copy_from_slice(&65535u16.to_be_bytes());
    assert_eq!(
        parse_packet(1000, 74, LinkType::Ethernet, &tot_over),
        ParseOutcome::Malformed(ParseError::IpTotalLenExceedsWire)
    );

    // 08: Ethernet 60B padded TCP ACK frame strips trailing padding
    let mut padded = eth_ipv4_tcp_base();
    padded.extend_from_slice(&[0xDE; 6]);
    let ParseOutcome::Parsed(pad_meta) = parse_packet(1000, 60, LinkType::Ethernet, &padded) else {
        panic!("expected Parsed padded frame");
    };
    assert_eq!(pad_meta.payload_len, 0);

    // 09: snaplen truncation preserves wire payload_len (verified in Vector 3A above)

    // 10: IPv4 first fragment (MF=1, off=0) vs non-first fragment (off=8)
    let mut first_frag = vec![0u8; 42];
    first_frag[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    first_frag[14] = 0x45;
    first_frag[16..18].copy_from_slice(&28u16.to_be_bytes());
    first_frag[20..22].copy_from_slice(&0x2000u16.to_be_bytes()); // MF=1, off=0
    first_frag[23] = 17;
    first_frag[34..36].copy_from_slice(&1111u16.to_be_bytes());
    first_frag[36..38].copy_from_slice(&2222u16.to_be_bytes());
    first_frag[38..40].copy_from_slice(&8u16.to_be_bytes());
    let ParseOutcome::Parsed(ff_meta) = parse_packet(1000, 42, LinkType::Ethernet, &first_frag)
    else {
        panic!("expected Parsed first fragment");
    };
    assert_ne!(ff_meta.meta_flags & meta_flags::IS_FRAGMENT, 0);
    assert_eq!(ff_meta.meta_flags & meta_flags::NON_FIRST_FRAG, 0);
    assert_eq!(ff_meta.src_port, 1111);

    let mut non_first = first_frag.clone();
    non_first[20..22].copy_from_slice(&0x0001u16.to_be_bytes()); // frag_off_8 = 1 (8B)
    let ParseOutcome::Parsed(nf_meta) = parse_packet(1000, 42, LinkType::Ethernet, &non_first)
    else {
        panic!("expected Parsed non-first fragment");
    };
    assert_ne!(nf_meta.meta_flags & meta_flags::IS_FRAGMENT, 0);
    assert_ne!(nf_meta.meta_flags & meta_flags::NON_FIRST_FRAG, 0);
    assert_eq!(nf_meta.src_port, 0);
    assert_eq!(nf_meta.dst_port, 0);

    // 11: TCP bad doff (<5) and tcp_hdr_len > ip_payload
    let mut bad_doff = eth_ipv4_tcp_base();
    bad_doff[46] = 0x40;
    assert_eq!(
        parse_packet(1000, 54, LinkType::Ethernet, &bad_doff),
        ParseOutcome::Malformed(ParseError::BadTcpDataOffset)
    );
    let mut big_doff = eth_ipv4_tcp_base();
    big_doff[46] = 0xF0;
    assert_eq!(
        parse_packet(1000, 54, LinkType::Ethernet, &big_doff),
        ParseOutcome::Malformed(ParseError::TcpHeaderExceedsIpPayload)
    );

    // 12: UDP len < 8 and udp_len > ip_payload
    let mut bad_udp = vec![0u8; 42];
    bad_udp[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    bad_udp[14] = 0x45;
    bad_udp[16..18].copy_from_slice(&28u16.to_be_bytes());
    bad_udp[23] = 17;
    bad_udp[38..40].copy_from_slice(&7u16.to_be_bytes());
    assert_eq!(
        parse_packet(1000, 42, LinkType::Ethernet, &bad_udp),
        ParseOutcome::Malformed(ParseError::BadUdpLen)
    );
    bad_udp[38..40].copy_from_slice(&256u16.to_be_bytes());
    assert_eq!(
        parse_packet(1000, 42, LinkType::Ethernet, &bad_udp),
        ParseOutcome::Malformed(ParseError::UdpLenExceedsIpPayload)
    );
}

#[test]
fn big_tcp_and_multi_link_types() {
    // BIG TCP: ip_total_len == 0 && wire_len > 1514 uses wire_len - l2_len
    let mut big = eth_ipv4_tcp_base();
    big[16..18].copy_from_slice(&0u16.to_be_bytes());
    let ParseOutcome::Parsed(big_meta) = parse_packet(5000, 70_000, LinkType::Ethernet, &big)
    else {
        panic!("expected Parsed BIG TCP");
    };
    assert_ne!(big_meta.meta_flags & meta_flags::BIG_TCP, 0);
    assert_eq!(big_meta.payload_len, 70_000 - 14 - 20 - 20);

    // LinuxSll2 (20B header, ethertype at [0..2]) + RawIp (0B) + LoopbackNull (4B)
    let base = eth_ipv4_tcp_base();
    let ip_part = &base[14..];

    let mut sll2 = vec![0u8; 20];
    sll2[0..2].copy_from_slice(&0x0800u16.to_be_bytes());
    sll2.extend_from_slice(ip_part);
    let ParseOutcome::Parsed(sll2_meta) =
        parse_packet(6000, sll2.len() as u32, LinkType::LinuxSll2, &sll2)
    else {
        panic!("expected Parsed LinuxSll2");
    };
    assert_eq!(sll2_meta.dst_port, 443);

    let ParseOutcome::Parsed(raw_meta) =
        parse_packet(7000, ip_part.len() as u32, LinkType::RawIp, ip_part)
    else {
        panic!("expected Parsed RawIp");
    };
    assert_eq!(raw_meta.src_port, 50000);

    let mut lo_null = vec![2, 0, 0, 0]; // AF_INET LE
    lo_null.extend_from_slice(ip_part);
    let ParseOutcome::Parsed(lo_meta) =
        parse_packet(8000, lo_null.len() as u32, LinkType::LoopbackNull, &lo_null)
    else {
        panic!("expected Parsed LoopbackNull");
    };
    assert_eq!(lo_meta.proto, 6);
}

#[test]
fn counters_track_all_categories() {
    let mut c = ParseCounters::default();
    c.record(&parse_packet(
        1,
        74,
        LinkType::Ethernet,
        &VEC_ETH_IPV4_TCP_SYN,
    ));
    c.record(&parse_packet(2, 13, LinkType::Ethernet, &[0; 13]));
    c.record(&parse_packet(3, 60, LinkType::Ethernet, &[0; 13]));
    let mut arp = [0u8; 42];
    arp[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
    c.record(&parse_packet(4, 42, LinkType::Ethernet, &arp));
    assert_eq!(c.total_read, 4);
    assert_eq!(c.parsed_ok, 1);
    assert_eq!(c.malformed_total(), 1);
    assert_eq!(c.truncated_total(), 1);
    assert_eq!(c.ignored_total(), 1);
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(
        bytes in prop::collection::vec(any::<u8>(), 0..512),
        wire_len in any::<u32>(),
        link_idx in 0usize..5,
    ) {
        let links = [
            LinkType::Ethernet,
            LinkType::LinuxSll,
            LinkType::LinuxSll2,
            LinkType::LoopbackNull,
            LinkType::RawIp,
        ];
        let _ = parse_packet(1_000_000, wire_len, links[link_idx], &bytes);
    }
}
