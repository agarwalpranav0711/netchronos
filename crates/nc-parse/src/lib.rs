//! Zero-copy, panic-free packet header parser for NetChronos (`v0.1.0`).
//!
//! All input slices are untrusted network bytes; indexing and panicking APIs are denied.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::panic)]

pub mod cursor;
pub mod dns;

use core::mem::size_of;
use cursor::{CursorShort, PacketCursor};
pub use dns::{DnsMeta, DnsNameError, DnsParseResult, decode_dns_name, parse_dns_message};

/// Maximum bytes captured per packet slot payload (`256 - 16 = 240` bytes).
pub const DEFAULT_SNAPLEN: usize = 240;

/// Link-layer encapsulation type mapped from `.pcap` / `libpcap` DLT numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum LinkType {
    Ethernet = 1,
    LinuxSll = 113,
    LinuxSll2 = 276,
    LoopbackNull = 0,
    RawIp = 101,
}

impl LinkType {
    /// Maps a `.pcap` global header `network` DLT code into a supported `LinkType`.
    #[inline]
    pub const fn from_pcap_dlt(dlt: u32) -> Option<Self> {
        match dlt {
            0 | 108 => Some(Self::LoopbackNull), // DLT_NULL (0), DLT_LOOP (108)
            1 => Some(Self::Ethernet),           // DLT_EN10MB
            12 | 101 | 228 => Some(Self::RawIp), // DLT_RAW variants
            113 => Some(Self::LinuxSll),         // DLT_LINUX_SLL
            276 => Some(Self::LinuxSll2),        // DLT_LINUX_SLL2
            _ => None,
        }
    }
}

/// Bitflags stored in `PacketMeta::meta_flags`.
pub mod meta_flags {
    pub const HAS_VLAN: u8 = 1 << 0;
    pub const IS_FRAGMENT: u8 = 1 << 1;
    pub const NON_FIRST_FRAG: u8 = 1 << 2;
    pub const CAP_TRUNCATED: u8 = 1 << 3;
    pub const IS_DNS: u8 = 1 << 4;
    pub const DNS_ERR: u8 = 1 << 5;
    pub const TCP_AE: u8 = 1 << 6;
    pub const BIG_TCP: u8 = 1 << 7;
}

/// Compact 48-byte C-layout packet metadata extracted without heap allocation.
///
/// Rust note: `#[repr(C)]` fixes field order in memory (unlike default `repr(Rust)`),
/// keeping the struct exactly 48 bytes with zero hidden padding.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PacketMeta {
    pub ts_us: u64,
    pub wire_len: u32,
    /// True wire L4 payload length (`ip_total_len - ip_hdr - l4_hdr`), NEVER clamped by `cap_len`.
    pub payload_len: u32,
    pub src_ip: u32,
    pub dst_ip: u32,
    pub seq: u32,
    pub ack: u32,
    pub cap_len: u16,
    pub src_port: u16,
    pub dst_port: u16,
    pub window: u16,
    pub vlan_id: u16,
    pub proto: u8,
    pub tcp_flags: u8,
    pub ttl: u8,
    pub meta_flags: u8,
    pub dns_rcode: u8,
    pub ip_flags: u8,
}

const _: () = assert!(size_of::<PacketMeta>() == 48);

/// Outcome of parsing a single captured frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseOutcome {
    Parsed(PacketMeta),
    Ignored(IgnoredProto),
    Truncated(TruncatedAt),
    Malformed(ParseError),
}

/// Valid non-v1 protocols ignored intentionally (tracked separately from errors).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum IgnoredProto {
    Ieee8023LengthFrame = 0,
    Arp = 1,
    Ipv6 = 2,
    OtherEtherType = 3,
    OtherIpv4Proto = 4,
}

impl IgnoredProto {
    pub const COUNT: usize = 5;
    pub const NAMES: [&'static str; Self::COUNT] = [
        "ieee_802_3",
        "arp",
        "ipv6",
        "other_ethertype",
        "other_ipv4_proto",
    ];
}

/// Layer at which `cap_len < wire_len` prevented extracting required header fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TruncatedAt {
    LinkHeader = 0,
    Ipv4Header = 1,
    TcpHeader = 2,
    UdpHeader = 3,
    DnsHeaderOrName = 4,
}

impl TruncatedAt {
    pub const COUNT: usize = 5;
    pub const NAMES: [&'static str; Self::COUNT] = [
        "link_header",
        "ipv4_header",
        "tcp_header",
        "udp_header",
        "dns",
    ];
}

/// Structural or semantic packet error on untrusted input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ParseError {
    WireTooShortLink = 0,
    VlanDepthExceeded = 1,
    BadIpVersion = 2,
    BadIpHeaderLen = 3,
    IpTotalLenBelowHeader = 4,
    IpTotalLenExceedsWire = 5,
    BadTcpDataOffset = 6,
    TcpHeaderExceedsIpPayload = 7,
    BadUdpLen = 8,
    UdpLenExceedsIpPayload = 9,
    MalformedTcpOption = 10,
    DnsHeaderTooShort = 11,
    DnsBadLabelType = 12,
    DnsPointerOutOfBounds = 13,
    DnsPointerForwardOrSelf = 14,
    DnsPointerLoop = 15,
    DnsNameTooLong = 16,
    DnsTruncatedMalformed = 17,
    DnsPointerIntoHeader = 18,
}

impl ParseError {
    pub const COUNT: usize = 19;
    pub const NAMES: [&'static str; Self::COUNT] = [
        "wire_too_short_link",
        "vlan_depth_exceeded",
        "bad_ip_version",
        "bad_ip_header_len",
        "ip_total_len_below_header",
        "ip_total_len_exceeds_wire",
        "bad_tcp_data_offset",
        "tcp_header_exceeds_ip_payload",
        "bad_udp_len",
        "udp_len_exceeds_ip_payload",
        "malformed_tcp_option",
        "dns_header_too_short",
        "dns_bad_label_type",
        "dns_pointer_out_of_bounds",
        "dns_pointer_forward_or_self",
        "dns_pointer_loop",
        "dns_name_too_long",
        "dns_truncated_malformed",
        "dns_pointer_into_header",
    ];
}

/// Flat zero-allocation counters updated during packet parsing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParseCounters {
    pub total_read: u64,
    pub parsed_ok: u64,
    pub ignored: [u64; IgnoredProto::COUNT],
    pub truncated: [u64; TruncatedAt::COUNT],
    pub malformed: [u64; ParseError::COUNT],
}

impl ParseCounters {
    /// Increments the counter corresponding to `outcome`.
    pub fn record(&mut self, outcome: &ParseOutcome) {
        self.total_read += 1;
        match outcome {
            ParseOutcome::Parsed(_) => self.parsed_ok += 1,
            ParseOutcome::Ignored(p) => {
                if let Some(slot) = self.ignored.get_mut(*p as usize) {
                    *slot += 1;
                }
            }
            ParseOutcome::Truncated(t) => {
                if let Some(slot) = self.truncated.get_mut(*t as usize) {
                    *slot += 1;
                }
            }
            ParseOutcome::Malformed(e) => {
                if let Some(slot) = self.malformed.get_mut(*e as usize) {
                    *slot += 1;
                }
            }
        }
    }

    pub fn ignored_total(&self) -> u64 {
        self.ignored.iter().sum()
    }

    pub fn truncated_total(&self) -> u64 {
        self.truncated.iter().sum()
    }

    pub fn malformed_total(&self) -> u64 {
        self.malformed.iter().sum()
    }
}

/// Compact stack-allocated TCP options extracted on the hot path without inflating `PacketMeta`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpOpts {
    pub mss: Option<u16>,
    pub ts_val: Option<u32>,
    pub ts_ecr: Option<u32>,
    pub window_scale: Option<u8>,
    pub has_sack_permitted: bool,
    pub has_sack: bool,
}

/// Parses a single captured frame into `PacketMeta` without panicking or allocating.
pub fn parse_packet(
    ts_us: u64,
    wire_len: u32,
    link_type: LinkType,
    cap_buf: &[u8],
) -> ParseOutcome {
    let mut ignored_dns = None;
    let mut ignored_tcp = TcpOpts::default();
    parse_packet_full(
        ts_us,
        wire_len,
        link_type,
        cap_buf,
        &mut ignored_dns,
        &mut ignored_tcp,
    )
}

/// Parses a single captured frame and writes optional UDP/53 `DnsMeta` out-of-band.
pub fn parse_packet_with_dns(
    ts_us: u64,
    wire_len: u32,
    link_type: LinkType,
    cap_buf: &[u8],
    dns_out: &mut Option<DnsMeta>,
) -> ParseOutcome {
    let mut ignored_tcp = TcpOpts::default();
    parse_packet_full(
        ts_us,
        wire_len,
        link_type,
        cap_buf,
        dns_out,
        &mut ignored_tcp,
    )
}

/// Parses a single captured frame and writes `DnsMeta` + `TcpOpts` out-of-band.
pub fn parse_packet_full(
    ts_us: u64,
    wire_len: u32,
    link_type: LinkType,
    cap_buf: &[u8],
    dns_out: &mut Option<DnsMeta>,
    tcp_opts_out: &mut TcpOpts,
) -> ParseOutcome {
    *dns_out = None;
    *tcp_opts_out = TcpOpts::default();
    let mut cursor = PacketCursor::new(cap_buf);
    let wire_len_usize = wire_len as usize;
    let cap_len_u16 = cap_buf.len().min(u16::MAX as usize) as u16;
    let mut meta_flags = if cap_buf.len() < wire_len_usize {
        meta_flags::CAP_TRUNCATED
    } else {
        0
    };

    let (ethertype, vlan_id, has_vlan) =
        match parse_link_layer(&mut cursor, wire_len_usize, link_type) {
            Ok(v) => v,
            Err(LinkResult::Ignored(p)) => return ParseOutcome::Ignored(p),
            Err(LinkResult::Truncated) => return ParseOutcome::Truncated(TruncatedAt::LinkHeader),
            Err(LinkResult::Malformed(e)) => return ParseOutcome::Malformed(e),
        };
    if has_vlan {
        meta_flags |= meta_flags::HAS_VLAN;
    }

    match ethertype {
        0x0800 => {}
        0x0806 => return ParseOutcome::Ignored(IgnoredProto::Arp),
        0x86DD => return ParseOutcome::Ignored(IgnoredProto::Ipv6),
        _ => return ParseOutcome::Ignored(IgnoredProto::OtherEtherType),
    }

    let l2_len = cursor.offset();
    parse_ipv4_and_l4(
        &mut cursor,
        ts_us,
        wire_len,
        wire_len_usize,
        l2_len,
        cap_len_u16,
        vlan_id,
        meta_flags,
        dns_out,
        tcp_opts_out,
    )
}

enum LinkResult {
    Ignored(IgnoredProto),
    Truncated,
    Malformed(ParseError),
}

fn parse_link_layer(
    cursor: &mut PacketCursor<'_>,
    wire_len: usize,
    link_type: LinkType,
) -> Result<(u16, u16, bool), LinkResult> {
    match link_type {
        LinkType::Ethernet => {
            if let Err(short) = cursor.check_wire_vs_cap(14, wire_len) {
                return Err(match short {
                    CursorShort::Wire => LinkResult::Malformed(ParseError::WireTooShortLink),
                    CursorShort::Cap => LinkResult::Truncated,
                });
            }
            let _dst = cursor.take_array::<6>().ok_or(LinkResult::Truncated)?;
            let _src = cursor.take_array::<6>().ok_or(LinkResult::Truncated)?;
            let mut ethertype = cursor.read_u16_be().ok_or(LinkResult::Truncated)?;
            if ethertype <= 0x05DC {
                return Err(LinkResult::Ignored(IgnoredProto::Ieee8023LengthFrame));
            }
            parse_vlan_stack(cursor, wire_len, &mut ethertype)
        }
        LinkType::LinuxSll => {
            if let Err(short) = cursor.check_wire_vs_cap(16, wire_len) {
                return Err(match short {
                    CursorShort::Wire => LinkResult::Malformed(ParseError::WireTooShortLink),
                    CursorShort::Cap => LinkResult::Truncated,
                });
            }
            let _prefix = cursor.take_array::<14>().ok_or(LinkResult::Truncated)?;
            let mut ethertype = cursor.read_u16_be().ok_or(LinkResult::Truncated)?;
            parse_vlan_stack(cursor, wire_len, &mut ethertype)
        }
        LinkType::LinuxSll2 => {
            if let Err(short) = cursor.check_wire_vs_cap(20, wire_len) {
                return Err(match short {
                    CursorShort::Wire => LinkResult::Malformed(ParseError::WireTooShortLink),
                    CursorShort::Cap => LinkResult::Truncated,
                });
            }
            let mut ethertype = cursor.read_u16_be().ok_or(LinkResult::Truncated)?;
            let _rest = cursor.take_array::<18>().ok_or(LinkResult::Truncated)?;
            parse_vlan_stack(cursor, wire_len, &mut ethertype)
        }
        LinkType::LoopbackNull => {
            if let Err(short) = cursor.check_wire_vs_cap(4, wire_len) {
                return Err(match short {
                    CursorShort::Wire => LinkResult::Malformed(ParseError::WireTooShortLink),
                    CursorShort::Cap => LinkResult::Truncated,
                });
            }
            let raw = cursor
                .take_array::<4>()
                .copied()
                .ok_or(LinkResult::Truncated)?;
            let le = u32::from_le_bytes(raw);
            let be = u32::from_be_bytes(raw);
            let family = if (le & 0xFFFF_0000) == 0 { le } else { be };
            match family {
                2 => Ok((0x0800, 0, false)),
                10 | 23 | 24 | 28 | 30 => Err(LinkResult::Ignored(IgnoredProto::Ipv6)),
                _ => Err(LinkResult::Ignored(IgnoredProto::OtherEtherType)),
            }
        }
        LinkType::RawIp => {
            if let Err(short) = cursor.check_wire_vs_cap(1, wire_len) {
                return Err(match short {
                    CursorShort::Wire => LinkResult::Malformed(ParseError::WireTooShortLink),
                    CursorShort::Cap => LinkResult::Truncated,
                });
            }
            let first = cursor
                .as_slice()
                .first()
                .copied()
                .ok_or(LinkResult::Truncated)?;
            match first >> 4 {
                4 => Ok((0x0800, 0, false)),
                6 => Err(LinkResult::Ignored(IgnoredProto::Ipv6)),
                _ => Err(LinkResult::Malformed(ParseError::BadIpVersion)),
            }
        }
    }
}

fn parse_vlan_stack(
    cursor: &mut PacketCursor<'_>,
    wire_len: usize,
    ethertype: &mut u16,
) -> Result<(u16, u16, bool), LinkResult> {
    let mut vlan_id = 0u16;
    let mut has_vlan = false;
    let mut depth = 0u8;

    while *ethertype == 0x8100 || *ethertype == 0x88A8 {
        if depth >= 2 {
            return Err(LinkResult::Malformed(ParseError::VlanDepthExceeded));
        }
        if let Err(short) = cursor.check_wire_vs_cap(4, wire_len) {
            return Err(match short {
                CursorShort::Wire => LinkResult::Malformed(ParseError::WireTooShortLink),
                CursorShort::Cap => LinkResult::Truncated,
            });
        }
        let tci = cursor.read_u16_be().ok_or(LinkResult::Truncated)?;
        *ethertype = cursor.read_u16_be().ok_or(LinkResult::Truncated)?;
        vlan_id = tci & 0x0FFF;
        has_vlan = true;
        depth += 1;
    }

    if *ethertype <= 0x05DC {
        return Err(LinkResult::Ignored(IgnoredProto::Ieee8023LengthFrame));
    }

    Ok((*ethertype, vlan_id, has_vlan))
}

#[allow(clippy::too_many_arguments)]
fn parse_ipv4_and_l4(
    cursor: &mut PacketCursor<'_>,
    ts_us: u64,
    wire_len: u32,
    wire_len_usize: usize,
    l2_len: usize,
    cap_len_u16: u16,
    vlan_id: u16,
    mut meta_flags: u8,
    dns_out: &mut Option<DnsMeta>,
    tcp_opts_out: &mut TcpOpts,
) -> ParseOutcome {
    if let Err(short) = cursor.check_wire_vs_cap(20, wire_len_usize) {
        return match short {
            CursorShort::Wire => ParseOutcome::Malformed(ParseError::BadIpHeaderLen),
            CursorShort::Cap => ParseOutcome::Truncated(TruncatedAt::Ipv4Header),
        };
    }

    let Some(hdr) = cursor.take_array::<20>() else {
        return ParseOutcome::Truncated(TruncatedAt::Ipv4Header);
    };

    let ver_ihl = hdr[0];
    let version = ver_ihl >> 4;
    if version != 4 {
        return ParseOutcome::Malformed(ParseError::BadIpVersion);
    }
    let ihl = ver_ihl & 0x0F;
    if ihl < 5 {
        return ParseOutcome::Malformed(ParseError::BadIpHeaderLen);
    }
    let ip_hdr_len = (ihl as usize) * 4;
    let raw_total_len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;

    let ip_wire_len = if raw_total_len == 0 && wire_len > 1514 {
        meta_flags |= meta_flags::BIG_TCP;
        match wire_len_usize.checked_sub(l2_len) {
            Some(v) if v >= ip_hdr_len => v,
            _ => return ParseOutcome::Malformed(ParseError::IpTotalLenBelowHeader),
        }
    } else {
        if raw_total_len < ip_hdr_len {
            return ParseOutcome::Malformed(ParseError::IpTotalLenBelowHeader);
        }
        let Some(end) = l2_len.checked_add(raw_total_len) else {
            return ParseOutcome::Malformed(ParseError::IpTotalLenExceedsWire);
        };
        if end > wire_len_usize {
            return ParseOutcome::Malformed(ParseError::IpTotalLenExceedsWire);
        }
        raw_total_len
    };

    // Skip IPv4 options first, then clamp remaining slice to wire IP payload length (strips L2 padding).
    let ip_opts_len = ip_hdr_len - 20;
    if ip_opts_len > 0 {
        if cursor.remaining() < ip_opts_len {
            return ParseOutcome::Truncated(TruncatedAt::Ipv4Header);
        }
        if cursor.take_slice(ip_opts_len).is_none() {
            return ParseOutcome::Truncated(TruncatedAt::Ipv4Header);
        }
    }

    let ip_wire_payload_len = ip_wire_len - ip_hdr_len;
    cursor.clamp_remaining(ip_wire_payload_len);

    let flags_frag = u16::from_be_bytes([hdr[6], hdr[7]]);
    let ip_flags = (flags_frag >> 13) as u8;
    let mf = (flags_frag & 0x2000) != 0;
    let frag_off_8 = flags_frag & 0x1FFF;
    let ttl = hdr[8];
    let proto = hdr[9];
    let src_ip = u32::from_be_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]);
    let dst_ip = u32::from_be_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);

    if mf || frag_off_8 > 0 {
        meta_flags |= meta_flags::IS_FRAGMENT;
    }

    if frag_off_8 > 0 {
        meta_flags |= meta_flags::NON_FIRST_FRAG;
        return ParseOutcome::Parsed(PacketMeta {
            ts_us,
            wire_len,
            payload_len: ip_wire_payload_len as u32,
            src_ip,
            dst_ip,
            seq: 0,
            ack: 0,
            cap_len: cap_len_u16,
            src_port: 0,
            dst_port: 0,
            window: 0,
            vlan_id,
            proto,
            tcp_flags: 0,
            ttl,
            meta_flags,
            dns_rcode: 0,
            ip_flags,
        });
    }

    match proto {
        6 => parse_tcp(
            cursor,
            ts_us,
            wire_len,
            ip_wire_payload_len,
            cap_len_u16,
            src_ip,
            dst_ip,
            vlan_id,
            ttl,
            ip_flags,
            meta_flags,
            tcp_opts_out,
        ),
        17 => parse_udp(
            cursor,
            ts_us,
            wire_len,
            ip_wire_payload_len,
            cap_len_u16,
            src_ip,
            dst_ip,
            vlan_id,
            ttl,
            ip_flags,
            meta_flags,
            dns_out,
        ),
        _ => ParseOutcome::Ignored(IgnoredProto::OtherIpv4Proto),
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_tcp(
    cursor: &mut PacketCursor<'_>,
    ts_us: u64,
    wire_len: u32,
    ip_wire_payload_len: usize,
    cap_len_u16: u16,
    src_ip: u32,
    dst_ip: u32,
    vlan_id: u16,
    ttl: u8,
    ip_flags: u8,
    mut meta_flags: u8,
    tcp_opts_out: &mut TcpOpts,
) -> ParseOutcome {
    if ip_wire_payload_len < 20 {
        return ParseOutcome::Malformed(ParseError::TcpHeaderExceedsIpPayload);
    }
    let Some(hdr) = cursor.take_array::<20>() else {
        return ParseOutcome::Truncated(TruncatedAt::TcpHeader);
    };

    let src_port = u16::from_be_bytes([hdr[0], hdr[1]]);
    let dst_port = u16::from_be_bytes([hdr[2], hdr[3]]);
    let seq = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    let ack = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
    let doff = hdr[12] >> 4;
    if doff < 5 {
        return ParseOutcome::Malformed(ParseError::BadTcpDataOffset);
    }
    let tcp_hdr_len = (doff as usize) * 4;
    if tcp_hdr_len > ip_wire_payload_len {
        return ParseOutcome::Malformed(ParseError::TcpHeaderExceedsIpPayload);
    }
    if (hdr[12] & 0x01) != 0 {
        meta_flags |= meta_flags::TCP_AE;
    }
    let tcp_flags = hdr[13];
    let window = u16::from_be_bytes([hdr[14], hdr[15]]);

    let opts_len = tcp_hdr_len - 20;
    if opts_len > 0 {
        let Some(opts) = cursor.take_slice(opts_len) else {
            return ParseOutcome::Truncated(TruncatedAt::TcpHeader);
        };
        if let Err(err) = validate_and_parse_tcp_options(opts, tcp_opts_out) {
            return ParseOutcome::Malformed(err);
        }
    }

    // Skip DNS parsing on TCP/53 in v1 (no stream reassembly; never error on continuations).
    let payload_len = (ip_wire_payload_len - tcp_hdr_len) as u32;
    ParseOutcome::Parsed(PacketMeta {
        ts_us,
        wire_len,
        payload_len,
        src_ip,
        dst_ip,
        seq,
        ack,
        cap_len: cap_len_u16,
        src_port,
        dst_port,
        window,
        vlan_id,
        proto: 6,
        tcp_flags,
        ttl,
        meta_flags,
        dns_rcode: 0,
        ip_flags,
    })
}

fn validate_and_parse_tcp_options(opts: &[u8], out: &mut TcpOpts) -> Result<(), ParseError> {
    let mut cur = PacketCursor::new(opts);
    while let Some([kind]) = cur.take_array::<1>().copied() {
        match kind {
            0 => break,    // End of Option List (RFC 9293 §3.2)
            1 => continue, // NOP
            _ => {
                let Some([opt_len]) = cur.take_array::<1>().copied() else {
                    return Err(ParseError::MalformedTcpOption);
                };
                if opt_len < 2 {
                    return Err(ParseError::MalformedTcpOption);
                }
                let val_len = (opt_len as usize) - 2;
                let Some(val) = cur.take_slice(val_len) else {
                    return Err(ParseError::MalformedTcpOption);
                };
                match (kind, opt_len) {
                    (2, 4) => {
                        if let (Some(&b0), Some(&b1)) = (val.first(), val.get(1)) {
                            out.mss = Some(u16::from_be_bytes([b0, b1]));
                        }
                    }
                    (3, 3) => {
                        if let Some(&shift) = val.first() {
                            out.window_scale = Some(shift.min(14));
                        }
                    }
                    (4, 2) => out.has_sack_permitted = true,
                    (5, l) if l >= 10 && (l - 2).is_multiple_of(8) && l <= 34 => {
                        out.has_sack = true;
                    }
                    (8, 10) => {
                        if let (
                            Some(&a0),
                            Some(&a1),
                            Some(&a2),
                            Some(&a3),
                            Some(&b0),
                            Some(&b1),
                            Some(&b2),
                            Some(&b3),
                        ) = (
                            val.first(),
                            val.get(1),
                            val.get(2),
                            val.get(3),
                            val.get(4),
                            val.get(5),
                            val.get(6),
                            val.get(7),
                        ) {
                            out.ts_val = Some(u32::from_be_bytes([a0, a1, a2, a3]));
                            out.ts_ecr = Some(u32::from_be_bytes([b0, b1, b2, b3]));
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_udp(
    cursor: &mut PacketCursor<'_>,
    ts_us: u64,
    wire_len: u32,
    ip_wire_payload_len: usize,
    cap_len_u16: u16,
    src_ip: u32,
    dst_ip: u32,
    vlan_id: u16,
    ttl: u8,
    ip_flags: u8,
    mut meta_flags: u8,
    dns_out: &mut Option<DnsMeta>,
) -> ParseOutcome {
    if ip_wire_payload_len < 8 {
        return ParseOutcome::Malformed(ParseError::UdpLenExceedsIpPayload);
    }
    let Some(hdr) = cursor.take_array::<8>() else {
        return ParseOutcome::Truncated(TruncatedAt::UdpHeader);
    };

    let src_port = u16::from_be_bytes([hdr[0], hdr[1]]);
    let dst_port = u16::from_be_bytes([hdr[2], hdr[3]]);
    let udp_len = u16::from_be_bytes([hdr[4], hdr[5]]) as usize;
    if udp_len < 8 {
        return ParseOutcome::Malformed(ParseError::BadUdpLen);
    }
    if udp_len > ip_wire_payload_len {
        return ParseOutcome::Malformed(ParseError::UdpLenExceedsIpPayload);
    }

    let dns_wire_len = udp_len - 8;
    let mut dns_rcode = 0u8;
    if src_port == 53 || dst_port == 53 {
        cursor.clamp_remaining(dns_wire_len);
        match dns::parse_dns_message(cursor.as_slice(), dns_wire_len) {
            DnsParseResult::Parsed(dns_meta) => {
                meta_flags |= meta_flags::IS_DNS;
                dns_rcode = dns_meta.rcode;
                if dns_meta.qr && dns_meta.rcode != 0 {
                    meta_flags |= meta_flags::DNS_ERR;
                }
                *dns_out = Some(dns_meta);
            }
            DnsParseResult::Truncated => {
                return ParseOutcome::Truncated(TruncatedAt::DnsHeaderOrName);
            }
            DnsParseResult::Malformed(err) => {
                return ParseOutcome::Malformed(err);
            }
        }
    }

    ParseOutcome::Parsed(PacketMeta {
        ts_us,
        wire_len,
        payload_len: dns_wire_len as u32,
        src_ip,
        dst_ip,
        seq: 0,
        ack: 0,
        cap_len: cap_len_u16,
        src_port,
        dst_port,
        window: 0,
        vlan_id,
        proto: 17,
        tcp_flags: 0,
        ttl,
        meta_flags,
        dns_rcode,
        ip_flags,
    })
}
