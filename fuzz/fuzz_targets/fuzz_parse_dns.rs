#![no_main]

use libfuzzer_sys::fuzz_target;
use nc_parse::parse_dns_message;

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    let wire_len = u16::from_le_bytes([data[0], data[1]]) as usize;
    let _ = parse_dns_message(&data[2..], wire_len);
});

