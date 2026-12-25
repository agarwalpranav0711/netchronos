#![no_main]

use libfuzzer_sys::fuzz_target;
use nc_engine::flow_store::decode_nflw_bytes;

fuzz_target!(|data: &[u8]| {
    let _ = decode_nflw_bytes(data);
});

