//! Zero-copy cursor over an immutable byte slice (`&'a [u8]`).
//!
//! Rust note: The lifetime `'a` ties returned sub-slices to the original packet
//! buffer so they can be read in place with zero heap copies and never dangle.

use crate::ParseError;

/// Bounds-checked forward cursor over untrusted packet bytes.
#[derive(Debug, Clone, Copy)]
pub struct PacketCursor<'a> {
    buf: &'a [u8],
    offset: usize,
}

impl<'a> PacketCursor<'a> {
    /// Wraps an input packet slice starting at byte offset 0.
    #[inline]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, offset: 0 }
    }

    /// Remaining unread bytes in the captured slice.
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.buf.len()
    }

    /// Bytes consumed so far from the start of the captured frame.
    #[inline]
    pub const fn offset(&self) -> usize {
        self.offset
    }

    /// Unread slice view.
    #[inline]
    pub const fn as_slice(&self) -> &'a [u8] {
        self.buf
    }

    /// Takes a fixed-size `&'a [u8; N]` prefix without runtime slice indexing.
    #[inline]
    pub fn take_array<const N: usize>(&mut self) -> Option<&'a [u8; N]> {
        let (head, tail) = self.buf.split_first_chunk::<N>()?;
        self.buf = tail;
        self.offset += N;
        Some(head)
    }

    /// Takes `n` bytes as a sub-slice, advancing the cursor, or returns `None`.
    #[inline]
    pub fn take_slice(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.buf.split_at_checked(n)?;
        self.buf = tail;
        self.offset += n;
        Some(head)
    }

    /// Reads an unsigned 16-bit big-endian integer, advancing by 2 bytes.
    #[inline]
    pub fn read_u16_be(&mut self) -> Option<u16> {
        self.take_array::<2>().copied().map(u16::from_be_bytes)
    }

    /// Reads an unsigned 32-bit big-endian integer, advancing by 4 bytes.
    #[inline]
    pub fn read_u32_be(&mut self) -> Option<u32> {
        self.take_array::<4>().copied().map(u32::from_be_bytes)
    }

    /// Clamps remaining bytes to at most `max_len` (strips Ethernet trailing padding).
    ///
    /// If `self.buf.len() < max_len` (snaplen truncation), leaves `self.buf` intact.
    #[inline]
    pub fn clamp_remaining(&mut self, max_len: usize) {
        if let Some((head, _)) = self.buf.split_at_checked(max_len) {
            self.buf = head;
        }
    }

    /// Checks that `n` bytes exist both on the wire (`wire_len`) and in `cap_buf`.
    #[inline]
    pub fn check_wire_vs_cap(&self, n: usize, wire_len: usize) -> Result<(), CursorShort> {
        let wire_end = self.offset.checked_add(n).ok_or(CursorShort::Wire)?;
        if wire_end > wire_len {
            return Err(CursorShort::Wire);
        }
        if self.buf.len() < n {
            return Err(CursorShort::Cap);
        }
        Ok(())
    }
}

/// Distinguishes wire-level truncation (malformed) from capture `snaplen` clipping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CursorShort {
    Wire,
    Cap,
}

/// Helper mapping a `ParseError` cleanly if someone only wants `Result`.
impl From<CursorShort> for ParseError {
    fn from(v: CursorShort) -> Self {
        match v {
            CursorShort::Wire => ParseError::WireTooShortLink,
            CursorShort::Cap => ParseError::WireTooShortLink,
        }
    }
}
