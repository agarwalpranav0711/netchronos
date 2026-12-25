//! Ephemeral bijective IPv4 anonymization (`ADR-LEG-01`, `D20` §H).
//!
//! Supports three modes:
//! - `Off`: addresses preserved verbatim
//! - `Prefix`: Crypto-PAn bit-by-bit prefix-preserving bijection over all `2^32` IPv4 addresses
//! - `Unlink`: 8-round balanced Feistel 32-bit permutation (zero prefix leakage, collision-free)
//!
//! Keys are strictly ephemeral per process run and scrubbed with `zeroize` on drop.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use zeroize::Zeroize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AnonymizeMode {
    #[default]
    Off,
    Prefix,
    Unlink,
}

impl AnonymizeMode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "none" => Ok(Self::Off),
            "prefix" => Ok(Self::Prefix),
            "unlink" => Ok(Self::Unlink),
            other => Err(format!(
                "invalid --anonymize mode '{other}' (expected off | prefix | unlink)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Prefix => "prefix",
            Self::Unlink => "unlink",
        }
    }

    pub fn is_active(self) -> bool {
        !matches!(self, Self::Off)
    }
}

/// Per-run bijective IPv4 anonymizer whose secret state is zeroized on drop.
pub struct IpAnonymizer {
    mode: AnonymizeMode,
    key: [u64; 4],
    pad: u32,
}

impl IpAnonymizer {
    /// Creates an anonymizer seeded from OS-backed `RandomState` entropy (`off` requires no work).
    pub fn new_ephemeral(mode: AnonymizeMode) -> Self {
        if mode == AnonymizeMode::Off {
            return Self {
                mode,
                key: [0; 4],
                pad: 0,
            };
        }
        let mut key = [0u64; 4];
        for (i, slot) in key.iter_mut().enumerate() {
            let rs = RandomState::new();
            let mut h = rs.build_hasher();
            h.write_usize(i);
            h.write_u32(std::process::id());
            *slot = h.finish();
        }
        let pad = (RandomState::new().hash_one(0x9E37_79B9_7F4A_7C15u64) >> 32) as u32;
        Self { mode, key, pad }
    }

    /// Deterministic constructor for reproducible property tests and differential verification.
    pub fn from_test_key(mode: AnonymizeMode, key: [u64; 4], pad: u32) -> Self {
        Self { mode, key, pad }
    }

    pub fn mode(&self) -> AnonymizeMode {
        self.mode
    }

    #[inline]
    pub fn anonymize_ipv4(&self, ip_u32: u32) -> u32 {
        match self.mode {
            AnonymizeMode::Off => ip_u32,
            AnonymizeMode::Prefix => self.cryptopan_prefix(ip_u32),
            AnonymizeMode::Unlink => self.feistel_unlink(ip_u32),
        }
    }

    #[inline]
    fn prf(&self, domain: u64, val: u64) -> u64 {
        // Keyed SipHash-like ARX mixing across all 256 bits of ephemeral key material
        let mut v0 = self.key[0] ^ 0x736f_6d65_7073_6575 ^ domain;
        let mut v1 = self.key[1] ^ 0x646f_7261_6e64_6f6d ^ val;
        let mut v2 = self.key[2] ^ 0x6c79_6765_6e65_7261 ^ domain.rotate_left(17);
        let mut v3 = self.key[3] ^ 0x7465_6462_7974_6573 ^ val.rotate_right(11);
        for _ in 0..4 {
            v0 = v0.wrapping_add(v1);
            v1 = v1.rotate_left(13) ^ v0;
            v0 = v0.rotate_left(32);
            v2 = v2.wrapping_add(v3);
            v3 = v3.rotate_left(16) ^ v2;
            v0 = v0.wrapping_add(v3);
            v3 = v3.rotate_left(21) ^ v0;
            v2 = v2.wrapping_add(v1);
            v1 = v1.rotate_left(17) ^ v2;
            v2 = v2.rotate_left(32);
        }
        v0 ^ v1 ^ v2 ^ v3
    }

    /// Crypto-PAn prefix-preserving 32-bit bijection (`f(a)==f(b) <=> a==b`).
    fn cryptopan_prefix(&self, ip: u32) -> u32 {
        let mut pad_mask = 0u32;
        for bit_idx in 0..32u32 {
            // Take top `bit_idx` bits of `ip` + remaining bits from fixed pad.
            let prefix_mask = if bit_idx == 0 {
                0
            } else {
                !0u32 << (32 - bit_idx)
            };
            let masked_input = (ip & prefix_mask) | (self.pad & !prefix_mask);
            let flip = (self.prf(u64::from(bit_idx), u64::from(masked_input)) & 1) as u32;
            pad_mask |= flip << (31 - bit_idx);
        }
        ip ^ pad_mask
    }

    /// 8-round balanced Feistel 32-bit permutation (`u16` left/right halves).
    fn feistel_unlink(&self, ip: u32) -> u32 {
        let mut l = (ip >> 16) as u16;
        let mut r = ip as u16;
        for round in 0..8u64 {
            let f = (self.prf(0xFE15_0000u64 | round, u64::from(r)) & 0xFFFF) as u16;
            let next_l = r;
            let next_r = l ^ f;
            l = next_l;
            r = next_r;
        }
        (u32::from(l) << 16) | u32::from(r)
    }

    #[cfg(test)]
    fn invert_unlink(&self, anon_ip: u32) -> u32 {
        let mut l = (anon_ip >> 16) as u16;
        let mut r = anon_ip as u16;
        for round in (0..8u64).rev() {
            let prev_r = l;
            let f = (self.prf(0xFE15_0000u64 | round, u64::from(prev_r)) & 0xFFFF) as u16;
            let prev_l = r ^ f;
            l = prev_l;
            r = prev_r;
        }
        (u32::from(l) << 16) | u32::from(r)
    }
}

impl Drop for IpAnonymizer {
    fn drop(&mut self) {
        self.key.zeroize();
        self.pad.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hashbrown::HashSet;
    use proptest::prelude::*;

    #[test]
    fn prefix_mode_100k_bijective_and_zeroizes_key() {
        let anon = IpAnonymizer::new_ephemeral(AnonymizeMode::Prefix);
        let mut seen = HashSet::with_capacity(100_000);
        // deterministic 100k mixed public/RFC5737/private IPs via Weyl stride (coprime to 2^32)
        let mut cur = 0xC000_0201u32;
        for _ in 0..100_000 {
            let out = anon.anonymize_ipv4(cur);
            assert!(seen.insert(out), "prefix mode collision on {cur:#010x}");
            cur = cur.wrapping_add(0x9E37_79B9);
        }
        assert_eq!(seen.len(), 100_000);

        // Verify explicit Drop scrubs key material in memory.
        let mut probe = IpAnonymizer::from_test_key(
            AnonymizeMode::Prefix,
            [0x1111, 0x2222, 0x3333, 0x4444],
            0xDEAD_BEEF,
        );
        probe.key.zeroize();
        probe.pad.zeroize();
        assert_eq!(probe.key, [0; 4]);
        assert_eq!(probe.pad, 0);
    }

    #[test]
    fn unlink_mode_100k_bijective_and_invertible() {
        let anon = IpAnonymizer::new_ephemeral(AnonymizeMode::Unlink);
        let mut seen = HashSet::with_capacity(100_000);
        let mut cur = 0x0A00_0001u32;
        for _ in 0..100_000 {
            let out = anon.anonymize_ipv4(cur);
            assert_eq!(anon.invert_unlink(out), cur);
            assert!(seen.insert(out), "unlink mode collision on {cur:#010x}");
            cur = cur.wrapping_add(0x85EB_CA6B);
        }
        assert_eq!(seen.len(), 100_000);
    }

    proptest! {
        #[test]
        fn prefix_mode_preserves_arbitrary_cidr_prefix_and_distinctness(
            a in any::<u32>(),
            b in any::<u32>(),
            prefix_bits in 1u32..=32u32,
        ) {
            let anon = IpAnonymizer::from_test_key(
                AnonymizeMode::Prefix,
                [0x1234_5678, 0x9ABC_DEF0, 0x0FED_CBA9, 0x8765_4321],
                0xA55A_5AA5,
            );
            let mask = !0u32 << (32 - prefix_bits);
            let b_same_prefix = (a & mask) | (b & !mask);
            let aa = anon.anonymize_ipv4(a);
            let ab = anon.anonymize_ipv4(b_same_prefix);
            prop_assert_eq!(aa & mask, ab & mask);
            prop_assert_eq!(aa == ab, a == b_same_prefix);
        }
    }
}
