//! Day-2 parser tests: D03 byte-verified vectors, D09 malformed cases 01-12,
//! multi-DLT link dispatch, BIG TCP rule, and proptest fuzz safety.

use nc_parse::{
    DnsMeta, DnsParseResult, IgnoredProto, LinkType, ParseCounters, ParseError, ParseOutcome,
    TcpOpts, TruncatedAt, decode_dns_name, meta_flags, parse_dns_message, parse_packet,
    parse_packet_full, parse_packet_with_dns,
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

/// D03 Vector 3C: Adversarial DNS self-referential pointer loop (0xC00C at DNS+12) = 56B.
const VEC_MALFORMED_DNS_SELF_LOOP: [u8; 56] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00, 0x45, 0x00,
    0x00, 0x2a, 0x22, 0x22, 0x40, 0x00, 0x40, 0x11, 0x46, 0x85, 0xc0, 0xa8, 0x01, 0x64, 0x08, 0x08,
    0x08, 0x08, 0xd4, 0x33, 0x00, 0x35, 0x00, 0x16, 0xb9, 0x81, 0xde, 0xad, 0x01, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x0c,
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

    // Vector 2: 802.1Q VLAN + UDP + DNS response w/ compression pointer in Answer RR
    let mut dns_out: Option<DnsMeta> = None;
    let ParseOutcome::Parsed(m2) = parse_packet_with_dns(
        2000,
        95,
        LinkType::Ethernet,
        &VEC_ETH_VLAN_IPV4_UDP_DNS_PTR,
        &mut dns_out,
    ) else {
        panic!("expected Parsed for VEC_ETH_VLAN_IPV4_UDP_DNS_PTR");
    };
    assert_ne!(m2.meta_flags & meta_flags::HAS_VLAN, 0);
    assert_ne!(m2.meta_flags & meta_flags::IS_DNS, 0);
    assert_eq!(m2.meta_flags & meta_flags::DNS_ERR, 0);
    assert_eq!(m2.dns_rcode, 0);
    assert_eq!(m2.vlan_id, 100);
    assert_eq!(m2.proto, 17);
    assert_eq!(m2.src_port, 53);
    assert_eq!(m2.dst_port, 54322);
    assert_eq!(m2.payload_len, 49);
    let dns_meta = dns_out.expect("DnsMeta should be populated for UDP/53");
    assert_eq!(dns_meta.id, 0x1234);
    assert!(dns_meta.qr);
    assert_eq!(dns_meta.rcode, 0);
    assert_eq!(dns_meta.qdcount, 1);
    assert_eq!(dns_meta.qtype, 1);
    assert_eq!(dns_meta.qclass, 1);
    assert_eq!(dns_meta.qname_bytes(), b"www.example.com");

    // Verify Answer[0] compression pointer at DNS offset 33 (`0xC0 0x0C` -> offset 12)
    let mut ans_buf = [0u8; 255];
    let (ans_len, _) = decode_dns_name(&VEC_ETH_VLAN_IPV4_UDP_DNS_PTR[46..], 49, 33, &mut ans_buf)
        .expect("Answer RR compression pointer should resolve");
    assert_eq!(&ans_buf[..ans_len as usize], b"www.example.com");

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

    // Vector 3C: Malformed DNS self-referential pointer loop
    assert_eq!(
        parse_packet(5000, 56, LinkType::Ethernet, &VEC_MALFORMED_DNS_SELF_LOOP),
        ParseOutcome::Malformed(ParseError::DnsPointerForwardOrSelf)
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

#[test]
fn d09_dns_malformed_cases_13_to_15_and_tcp53_skip() {
    fn wrap_udp53(dns: &[u8], wire_dns_len: Option<usize>) -> (u32, Vec<u8>) {
        let full_dns_len = wire_dns_len.unwrap_or(dns.len());
        let udp_len = (8 + full_dns_len) as u16;
        let ip_len = 20 + udp_len;
        let wire_len = 14 + ip_len as u32;
        let mut frame = vec![0u8; 14 + 20 + 8 + dns.len()];
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        frame[14] = 0x45;
        frame[16..18].copy_from_slice(&ip_len.to_be_bytes());
        frame[22] = 64;
        frame[23] = 17;
        frame[26..30].copy_from_slice(&[192, 0, 2, 10]);
        frame[30..34].copy_from_slice(&[203, 0, 113, 53]);
        frame[34..36].copy_from_slice(&53535u16.to_be_bytes());
        frame[36..38].copy_from_slice(&53u16.to_be_bytes());
        frame[38..40].copy_from_slice(&udp_len.to_be_bytes());
        frame[42..].copy_from_slice(dns);
        (wire_len, frame)
    }

    fn dns_hdr(qdcount: u16, qr_rcode: (bool, u8)) -> Vec<u8> {
        let flags: u16 = if qr_rcode.0 { 0x8000 } else { 0 } | (qr_rcode.1 as u16 & 0x0F);
        let mut v = Vec::with_capacity(12);
        v.extend_from_slice(&0xBEEFu16.to_be_bytes());
        v.extend_from_slice(&flags.to_be_bytes());
        v.extend_from_slice(&qdcount.to_be_bytes());
        v.extend_from_slice(&[0u8; 6]);
        v
    }

    // 13a: self-loop (0xC0 0x0C at DNS+12)
    let mut d13a = dns_hdr(1, (false, 0));
    d13a.extend_from_slice(&[0xC0, 0x0C]);
    assert_eq!(
        parse_dns_message(&d13a, d13a.len()),
        DnsParseResult::Malformed(ParseError::DnsPointerForwardOrSelf)
    );

    // 13b: mutual 2-node loop (12 -> 14, 14 -> 12)
    let mut d13b = dns_hdr(1, (false, 0));
    d13b.extend_from_slice(&[0xC0, 0x0E, 0xC0, 0x0C]);
    assert_eq!(
        parse_dns_message(&d13b, d13b.len()),
        DnsParseResult::Malformed(ParseError::DnsPointerForwardOrSelf)
    );

    // 13c: pointer into DNS header (target < 12)
    let mut d13c = dns_hdr(1, (false, 0));
    d13c.extend_from_slice(&[0xC0, 0x00]);
    assert_eq!(
        parse_dns_message(&d13c, d13c.len()),
        DnsParseResult::Malformed(ParseError::DnsPointerIntoHeader)
    );

    // 14a: Mid-label backward pointer trap (`target = 22 < 33`, inside label at 12!)
    // offset 12: len=20 (`0x14`), bytes 13..=32 (with byte 22 = 0x0A len=10 -> lands at 33!),
    // offset 33..35: `0xC0 0x16` (pointer -> 22).
    let mut d14a = dns_hdr(1, (false, 0));
    d14a.push(20); // offset 12
    d14a.extend_from_slice(&[b'a'; 20]); // offsets 13..=32
    d14a[22] = 10; // inside label: len=10 spanning 23..=32 -> ends at 33!
    d14a.extend_from_slice(&[0xC0, 0x16]); // offset 33 -> ptr to 22
    assert_eq!(
        parse_dns_message(&d14a, d14a.len()),
        DnsParseResult::Malformed(ParseError::DnsPointerLoop)
    );

    // 14b: >255 wire octets (5 labels of length 63 -> 320 > 255)
    let mut d14b = dns_hdr(1, (false, 0));
    for _ in 0..5 {
        d14b.push(63);
        d14b.extend_from_slice(&[b'x'; 63]);
    }
    d14b.push(0);
    assert_eq!(
        parse_dns_message(&d14b, d14b.len()),
        DnsParseResult::Malformed(ParseError::DnsNameTooLong)
    );

    // 14c: > MAX_DNS_JUMPS (17 chained backward pointers: 12:[0x01,'a',0], 15->12, 17->15, ...)
    let mut d14c = dns_hdr(1, (false, 0));
    d14c.extend_from_slice(&[0x01, b'a', 0x00]); // offset 12..15
    let mut prev_ptr_off = 12usize;
    for _ in 0..17 {
        let cur_off = d14c.len();
        d14c.push(0xC0 | ((prev_ptr_off >> 8) as u8));
        d14c.push((prev_ptr_off & 0xFF) as u8);
        prev_ptr_off = cur_off;
    }
    let mut jbuf = [0u8; 255];
    assert_eq!(
        decode_dns_name(&d14c, d14c.len(), prev_ptr_off, &mut jbuf),
        Err(nc_parse::DnsNameError::Malformed(
            ParseError::DnsPointerLoop
        ))
    );

    // Verify NXDOMAIN response sets DNS_ERR and dns_rcode=3:
    let mut nx = dns_hdr(1, (true, 3));
    nx.extend_from_slice(b"\x03bad\x07example\x00\x00\x01\x00\x01");
    let (wl, frame) = wrap_udp53(&nx, None);
    let mut dns_out = None;
    let ParseOutcome::Parsed(nx_meta) =
        parse_packet_with_dns(1000, wl, LinkType::Ethernet, &frame, &mut dns_out)
    else {
        panic!("expected Parsed NXDOMAIN");
    };
    assert_eq!(nx_meta.dns_rcode, 3);
    assert_ne!(nx_meta.meta_flags & meta_flags::DNS_ERR, 0);
    assert_eq!(dns_out.unwrap().qname_bytes(), b"bad.example");

    // 15a: bad label types (0x41 and 0x80)
    let mut d15a = dns_hdr(1, (false, 0));
    d15a.push(0x41);
    assert_eq!(
        parse_dns_message(&d15a, d15a.len()),
        DnsParseResult::Malformed(ParseError::DnsBadLabelType)
    );
    d15a[12] = 0x80;
    assert_eq!(
        parse_dns_message(&d15a, d15a.len()),
        DnsParseResult::Malformed(ParseError::DnsBadLabelType)
    );

    // 15b: out-of-bounds pointer (`0xC0 0xFA` = 250 >= 14) -> caught as forward/self first unless pos > 250;
    // test with wire_len mismatch in wrap_udp53 + direct decode_dns_name past wire_len:
    let mut out = [0u8; 255];
    let mut d15b = vec![0u8; 260];
    d15b[0..12].copy_from_slice(&dns_hdr(1, (false, 0)));
    d15b[255..257].copy_from_slice(&[0xC0, 0xFA]); // pos=255, target=250 < 255, but wire_len=240 < 250!
    assert_eq!(
        nc_parse::decode_dns_name(&d15b, 240, 255, &mut out),
        Err(nc_parse::DnsNameError::Malformed(
            ParseError::DnsTruncatedMalformed
        ))
    );

    // 15c: wire DNS header < 12B vs snaplen truncated DNS header
    let (wl_short, f_short) = wrap_udp53(&[0u8; 6], None);
    assert_eq!(
        parse_packet(1000, wl_short, LinkType::Ethernet, &f_short),
        ParseOutcome::Malformed(ParseError::DnsHeaderTooShort)
    );
    let (wl_trunc, f_trunc) = wrap_udp53(&[0u8; 6], Some(30));
    assert_eq!(
        parse_packet(1000, wl_trunc, LinkType::Ethernet, &f_trunc),
        ParseOutcome::Truncated(TruncatedAt::DnsHeaderOrName)
    );

    // TCP/53 continuation segment must parse cleanly and NEVER emit a DNS error
    let mut tcp53 = eth_ipv4_tcp_base();
    tcp53[16..18].copy_from_slice(&50u16.to_be_bytes());
    tcp53[36..38].copy_from_slice(&53u16.to_be_bytes());
    tcp53.extend_from_slice(&[0x41, 0xC0, 0x0C, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00]);
    let mut tcp_dns_out = Some(DnsMeta {
        id: 1,
        qr: false,
        opcode: 0,
        rcode: 0,
        qdcount: 0,
        qtype: 0,
        qclass: 0,
        qname_len: 0,
        qname_truncated: false,
        qname: [0; 255],
    });
    let ParseOutcome::Parsed(tcp_meta) = parse_packet_with_dns(
        1000,
        tcp53.len() as u32,
        LinkType::Ethernet,
        &tcp53,
        &mut tcp_dns_out,
    ) else {
        panic!("TCP/53 continuation must not fail DNS check");
    };
    assert_eq!(tcp_meta.payload_len, 10);
    assert!(tcp_dns_out.is_none());
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: if cfg!(miri) { 4 } else { 256 },
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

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
        let mut dns = None;
        let _ = parse_packet_with_dns(1_000_000, wire_len, links[link_idx], &bytes, &mut dns);
    }

    #[test]
    fn arbitrary_dns_bytes_never_panic_and_always_terminate(
        dns_bytes in prop::collection::vec(any::<u8>(), 0..512),
        wire_len in 0usize..1024,
    ) {
        let _ = parse_dns_message(&dns_bytes, wire_len);
    }
}

#[test]
fn tcp_options_extracted_with_ws_clamp_sack_timestamps_and_zero_len_guard() {
    let mut dns = None;
    let mut opts = TcpOpts::default();
    let ParseOutcome::Parsed(_) = parse_packet_full(
        1000,
        VEC_ETH_IPV4_TCP_SYN.len() as u32,
        LinkType::Ethernet,
        &VEC_ETH_IPV4_TCP_SYN,
        &mut dns,
        &mut opts,
    ) else {
        panic!("expected Parsed for VEC_ETH_IPV4_TCP_SYN");
    };
    assert_eq!(opts.mss, Some(1460));
    assert_eq!(opts.ts_val, Some(0x1234_5678));
    assert_eq!(opts.ts_ecr, Some(0));
    assert_eq!(opts.window_scale, Some(7));
    assert!(opts.has_sack_permitted);
    assert!(!opts.has_sack);

    // Custom frame: WS shift=20 (must clamp to 14 per RFC 7323) + SACK (1 block: len=10)
    let mut pkt = eth_ipv4_tcp_base();
    pkt[46] = 0x90; // doff = 9 (36 bytes = 20 base + 16 options)
    // Options: WS(kind=3, len=3, shift=20), NOP, SACK(kind=5, len=10, 8 bytes edges), EOL, EOL
    pkt.extend_from_slice(&[3, 3, 20, 1, 5, 10, 0, 0, 0, 100, 0, 0, 0, 200, 0, 0]);
    let ip_tot = (pkt.len() - 14) as u16;
    pkt[16..18].copy_from_slice(&ip_tot.to_be_bytes());
    let mut opts2 = TcpOpts::default();
    let ParseOutcome::Parsed(_) = parse_packet_full(
        2000,
        pkt.len() as u32,
        LinkType::Ethernet,
        &pkt,
        &mut dns,
        &mut opts2,
    ) else {
        panic!("expected Parsed for WS+SACK test frame");
    };
    assert_eq!(opts2.window_scale, Some(14));
    assert!(opts2.has_sack);

    // D03 Vector 3B: option len=0 terminates cleanly with MalformedTcpOption
    assert_eq!(
        parse_packet_full(
            3000,
            VEC_MALFORMED_TCP_OPT_ZERO_LEN.len() as u32,
            LinkType::Ethernet,
            &VEC_MALFORMED_TCP_OPT_ZERO_LEN,
            &mut dns,
            &mut opts2,
        ),
        ParseOutcome::Malformed(ParseError::MalformedTcpOption)
    );
}
