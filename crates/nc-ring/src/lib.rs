//! Lock-free single-producer single-consumer ring buffer for NetChronos.
//!
//! Day 1 stub: full `Producer`/`Consumer` implementation arrives on Day 4.

#![deny(unsafe_code)]

/// Placeholder marker verifying workspace wiring on Day 1.
pub const SLOT_BYTES: usize = 256;

#[cfg(test)]
mod tests {
    use super::SLOT_BYTES;

    #[test]
    fn slot_size_is_cache_line_multiple() {
        assert_eq!(SLOT_BYTES % 128, 0);
    }
}
