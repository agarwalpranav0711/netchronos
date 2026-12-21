//! Cycle-proof, zero-allocation DNS wire-format parser (`RFC 1035`).
//!
//! Anchors all compression pointer offsets at byte 0 of the DNS message and
//! enforces four simultaneous loop/bounds guards:
//! 1. `target >= 12` and `target < current_pos` (no header/forward/self pointers)
//! 2. `target < dns.len()` (within captured slice) and `< dns_wire_len`
//! 3. 512-bit stack visited-offset bitmap (`[u64; 8]`) catching mid-label loops
//! 4. `MAX_DNS_JUMPS = 16` and `RFC 1035` `255`-octet decoded wire-name cap

use crate::{ParseError, cursor::PacketCursor};

/// Maximum compression pointer jumps allowed while decoding one DNS name.
pub const MAX_DNS_JUMPS: u8 = 16;

/// Zero-allocation DNS Question[0] + header summary extracted out-of-band from `PacketMeta`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsMeta {
    pub id: u16,
    pub qr: bool,
    pub opcode: u8,
    pub rcode: u8,
    pub qdcount: u16,
    pub qtype: u16,
    pub qclass: u16,
    pub qname_len: u8,
    pub qname_truncated: bool,
    pub qname: [u8; 255],
}

impl DnsMeta {
    /// Returns the decoded ASCII QNAME slice (e.g. `b"www.example.com"`).
    pub fn qname_bytes(&self) -> &[u8] {
        self.qname.get(..self.qname_len as usize).unwrap_or(&[])
    }
}

/// Outcome specific to DNS parsing, mapped into `ParseOutcome` by `nc-parse`.
///
/// `Parsed(DnsMeta)` holds a stack `[u8; 255]` buffer to avoid heap allocation (`Box`).
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsParseResult {
    Parsed(DnsMeta),
    Truncated,
    Malformed(ParseError),
}

/// Parses a DNS message starting at byte 0 (`dns_wire_len` is `udp_len - 8`).
pub fn parse_dns_message(dns: &[u8], dns_wire_len: usize) -> DnsParseResult {
    if dns_wire_len < 12 {
        return DnsParseResult::Malformed(ParseError::DnsHeaderTooShort);
    }
    let mut cur = PacketCursor::new(dns);
    let Some(hdr) = cur.take_array::<12>() else {
        return DnsParseResult::Truncated;
    };

    let id = u16::from_be_bytes([hdr[0], hdr[1]]);
    let flags = u16::from_be_bytes([hdr[2], hdr[3]]);
    let qr = (flags & 0x8000) != 0;
    let opcode = ((flags >> 11) & 0x0F) as u8;
    let rcode = (flags & 0x0F) as u8;
    let qdcount = u16::from_be_bytes([hdr[4], hdr[5]]);

    let mut meta = DnsMeta {
        id,
        qr,
        opcode,
        rcode,
        qdcount,
        qtype: 0,
        qclass: 0,
        qname_len: 0,
        qname_truncated: false,
        qname: [0u8; 255],
    };

    if qdcount == 0 {
        return DnsParseResult::Parsed(meta);
    }

    let (qname_len, q_tail) = match decode_dns_name(dns, dns_wire_len, 12, &mut meta.qname) {
        Ok(v) => v,
        Err(DnsNameError::Truncated) => return DnsParseResult::Truncated,
        Err(DnsNameError::Malformed(e)) => return DnsParseResult::Malformed(e),
    };
    meta.qname_len = qname_len;

    let Some(tail_end) = q_tail.checked_add(4) else {
        return DnsParseResult::Malformed(ParseError::DnsTruncatedMalformed);
    };
    if tail_end <= dns.len() {
        if let (Some(qt), Some(qc)) = (read_u16_at(dns, q_tail), read_u16_at(dns, q_tail + 2)) {
            meta.qtype = qt;
            meta.qclass = qc;
        }
    } else if tail_end <= dns_wire_len {
        meta.qname_truncated = true;
    } else {
        return DnsParseResult::Malformed(ParseError::DnsTruncatedMalformed);
    }

    DnsParseResult::Parsed(meta)
}

/// Error while decoding a DNS wire-format domain name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsNameError {
    Truncated,
    Malformed(ParseError),
}

/// Decodes one DNS domain name starting at `start_offset` (from DNS byte 0) into `out`.
///
/// Returns `(ascii_len, offset_after_name_in_question)` on success.
pub fn decode_dns_name(
    dns: &[u8],
    dns_wire_len: usize,
    start_offset: usize,
    out: &mut [u8; 255],
) -> Result<(u8, usize), DnsNameError> {
    let mut pos = start_offset;
    let mut out_len = 0usize;
    let mut wire_octets = 0usize;
    let mut jumps = 0u8;
    let mut visited = [0u64; 8]; // 512-bit visited-offset bitmap on stack
    let mut end_of_name: Option<usize> = None;

    loop {
        let Some(&b0) = dns.get(pos) else {
            return if pos < dns_wire_len {
                Err(DnsNameError::Truncated)
            } else {
                Err(DnsNameError::Malformed(ParseError::DnsTruncatedMalformed))
            };
        };

        match b0 & 0xC0 {
            0x00 => {
                let label_len = (b0 & 0x3F) as usize;
                if label_len == 0 {
                    wire_octets = wire_octets
                        .checked_add(1)
                        .ok_or(DnsNameError::Malformed(ParseError::DnsNameTooLong))?;
                    if wire_octets > 255 {
                        return Err(DnsNameError::Malformed(ParseError::DnsNameTooLong));
                    }
                    if end_of_name.is_none() {
                        end_of_name = Some(pos + 1);
                    }
                    break;
                }

                // Reserve 1 byte for this label's length octet plus at least 1 byte for root `0x00`
                // if we haven't ended yet. Checking `wire_octets + 1 + label_len + 1 > 255`
                // enforces RFC 1035 §2.3.4's 255-octet wire cap.
                let next_wire = wire_octets
                    .checked_add(1 + label_len)
                    .ok_or(DnsNameError::Malformed(ParseError::DnsNameTooLong))?;
                if next_wire + 1 > 255 {
                    return Err(DnsNameError::Malformed(ParseError::DnsNameTooLong));
                }
                wire_octets = next_wire;

                let label_start = pos + 1;
                let Some(label_end) = label_start.checked_add(label_len) else {
                    return Err(DnsNameError::Malformed(ParseError::DnsTruncatedMalformed));
                };
                if label_end > dns_wire_len {
                    return Err(DnsNameError::Malformed(ParseError::DnsTruncatedMalformed));
                }
                let Some(label) = dns.get(label_start..label_end) else {
                    return Err(DnsNameError::Truncated);
                };

                if out_len > 0 {
                    let dot = out
                        .get_mut(out_len)
                        .ok_or(DnsNameError::Malformed(ParseError::DnsNameTooLong))?;
                    *dot = b'.';
                    out_len += 1;
                }
                let dst = out
                    .get_mut(out_len..out_len + label_len)
                    .ok_or(DnsNameError::Malformed(ParseError::DnsNameTooLong))?;
                dst.copy_from_slice(label);
                out_len += label_len;

                pos = label_end;
            }
            0xC0 => {
                let ptr_end = pos
                    .checked_add(2)
                    .ok_or(DnsNameError::Malformed(ParseError::DnsTruncatedMalformed))?;
                if ptr_end > dns_wire_len {
                    return Err(DnsNameError::Malformed(ParseError::DnsTruncatedMalformed));
                }
                let Some(&b1) = dns.get(pos + 1) else {
                    return Err(DnsNameError::Truncated);
                };
                let target = (((b0 & 0x3F) as usize) << 8) | (b1 as usize);

                if target < 12 {
                    return Err(DnsNameError::Malformed(ParseError::DnsPointerIntoHeader));
                }
                if target >= pos {
                    return Err(DnsNameError::Malformed(ParseError::DnsPointerForwardOrSelf));
                }
                if target >= dns_wire_len {
                    return Err(DnsNameError::Malformed(ParseError::DnsPointerOutOfBounds));
                }
                if target >= dns.len() {
                    return Err(DnsNameError::Truncated);
                }

                jumps += 1;
                if jumps > MAX_DNS_JUMPS {
                    return Err(DnsNameError::Malformed(ParseError::DnsPointerLoop));
                }

                if mark_visited(&mut visited, pos) || mark_visited(&mut visited, target) {
                    return Err(DnsNameError::Malformed(ParseError::DnsPointerLoop));
                }

                if end_of_name.is_none() {
                    end_of_name = Some(ptr_end);
                }
                pos = target;
            }
            _ => return Err(DnsNameError::Malformed(ParseError::DnsBadLabelType)),
        }
    }

    Ok((out_len as u8, end_of_name.unwrap_or(pos)))
}

#[inline]
fn mark_visited(visited: &mut [u64; 8], offset: usize) -> bool {
    if offset >= 512 {
        return false;
    }
    let word_idx = offset >> 6;
    let bit = 1u64 << (offset & 63);
    if let Some(word) = visited.get_mut(word_idx) {
        let already = (*word & bit) != 0;
        *word |= bit;
        already
    } else {
        false
    }
}

#[inline]
fn read_u16_at(buf: &[u8], offset: usize) -> Option<u16> {
    let b0 = *buf.get(offset)?;
    let b1 = *buf.get(offset + 1)?;
    Some(u16::from_be_bytes([b0, b1]))
}
