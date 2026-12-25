#![no_main]

use libfuzzer_sys::fuzz_target;
use nc_engine::store::validate_and_decode_nchr_slice;

fuzz_target!(|data: &[u8]| {
    let _ = validate_and_decode_nchr_slice(data);
});

