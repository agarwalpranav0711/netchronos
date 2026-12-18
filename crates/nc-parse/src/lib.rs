//! Zero-copy, panic-free packet header parser for NetChronos.
//!
//! All input slices are untrusted network bytes; indexing and panicking APIs are denied.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::panic)]

/// Maximum bytes captured per packet slot payload (`256 - 16 = 240` bytes).
pub const DEFAULT_SNAPLEN: usize = 240;

#[cfg(test)]
mod tests {
    use super::DEFAULT_SNAPLEN;

    #[test]
    fn default_snaplen_fits_max_l2_l3_l4_headers() {
        // Eth(14) + QinQ(8) + max IPv4(60) + max TCP(60) = 142 bytes.
        const { assert!(DEFAULT_SNAPLEN >= 142) };
    }
}
