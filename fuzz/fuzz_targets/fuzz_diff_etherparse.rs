#![no_main]

use etherparse::{LaxNetSlice, LaxSlicedPacket, TransportSlice};
use libfuzzer_sys::fuzz_target;
use nc_parse::{LinkType, ParseOutcome, meta_flags, parse_packet};

fuzz_target!(|data: &[u8]| {
    // Compare full-wire Ethernet II IPv4+TCP/UDP non-fragment packets.
    let wire_len = match u32::try_from(data.len()) {
        Ok(v) => v,
        Err(_) => return,
    };
    let ParseOutcome::Parsed(meta) = parse_packet(1_000_000, wire_len, LinkType::Ethernet, data)
    else {
        return;
    };
    if (meta.meta_flags & (meta_flags::IS_FRAGMENT | meta_flags::BIG_TCP)) != 0 {
        return;
    }

    let Ok(ep) = LaxSlicedPacket::from_ethernet(data) else {
        return;
    };
    if ep.stop_err.is_some() {
        return;
    }
    let Some(LaxNetSlice::Ipv4(ipv4)) = ep.net else {
        return;
    };
    let hdr = ipv4.header();
    if hdr.fragments_offset().value() != 0 || hdr.more_fragments() {
        return;
    }

    assert_eq!(meta.src_ip, u32::from_be_bytes(hdr.source()));
    assert_eq!(meta.dst_ip, u32::from_be_bytes(hdr.destination()));
    assert_eq!(meta.proto, hdr.protocol().0);

    match ep.transport {
        Some(TransportSlice::Tcp(tcp)) => {
            assert_eq!(meta.proto, 6);
            assert_eq!(meta.src_port, tcp.source_port());
            assert_eq!(meta.dst_port, tcp.destination_port());
            assert_eq!(meta.seq, tcp.sequence_number());
            assert_eq!(meta.ack, tcp.acknowledgment_number());
            let ep_flags: u8 = (u8::from(tcp.fin()))
                | (u8::from(tcp.syn()) << 1)
                | (u8::from(tcp.rst()) << 2)
                | (u8::from(tcp.psh()) << 3)
                | (u8::from(tcp.ack()) << 4)
                | (u8::from(tcp.urg()) << 5)
                | (u8::from(tcp.ece()) << 6)
                | (u8::from(tcp.cwr()) << 7);
            assert_eq!(meta.tcp_flags, ep_flags);
        }
        Some(TransportSlice::Udp(udp)) => {
            assert_eq!(meta.proto, 17);
            assert_eq!(meta.src_port, udp.source_port());
            assert_eq!(meta.dst_port, udp.destination_port());
        }
        _ => {}
    }
});

