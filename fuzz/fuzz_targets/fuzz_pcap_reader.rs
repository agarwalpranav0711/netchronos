#![no_main]

use libfuzzer_sys::fuzz_target;
use nc_engine::capture::PcapReader;
use std::io::Cursor;

fuzz_target!(|data: &[u8]| {
    if let Ok(mut reader) = PcapReader::from_reader(Cursor::new(data)) {
        for _ in 0..8_192 {
            match reader.next_packet() {
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => break,
            }
        }
    }
});

