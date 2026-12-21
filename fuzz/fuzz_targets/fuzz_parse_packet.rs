#![no_main]

use libfuzzer_sys::fuzz_target;
use nc_parse::{LinkType, ParseOutcome, parse_packet_with_dns};

fuzz_target!(|data: &[u8]| {
    if data.len() < 5 {
        return;
    }
    let wire_len = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let link = match data[4] % 5 {
        0 => LinkType::Ethernet,
        1 => LinkType::LinuxSll,
        2 => LinkType::LinuxSll2,
        3 => LinkType::LoopbackNull,
        _ => LinkType::RawIp,
    };
    let cap_buf = &data[5..];
    let mut dns = None;
    let outcome = parse_packet_with_dns(1_000_000, wire_len, link, cap_buf, &mut dns);
    if let ParseOutcome::Parsed(meta) = outcome {
        assert!(meta.cap_len as usize <= cap_buf.len());
    }
});

