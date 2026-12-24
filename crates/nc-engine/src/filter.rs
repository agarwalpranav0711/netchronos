//! Zero-regex recursive-descent query filter parser and AST (`<= 512 B`, `<= 16` clauses, `<= 8` flags).
//!
//! Grammar:
//! ```text
//! filter     := clause ( (" " | "&")+ clause )*
//! clause     := key "=" value
//! key        := "ip" | "src" | "dst" | "port" | "sport" | "dport" | "proto" | "flags" | "retransmit" | "flow"
//! ```

use crate::flow::{FlowSummary, derived_flags};
use crate::store::BlockIndexEntry;
use nc_parse::PacketMeta;
use std::net::Ipv4Addr;

pub const MAX_FILTER_BYTES: usize = 512;
pub const MAX_FILTER_CLAUSES: usize = 16;
pub const MAX_FLAGS_PER_CLAUSE: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterError {
    TooLong { len: usize, max: usize },
    TooManyClauses { count: usize, max: usize },
    TooManyFlags { count: usize, max: usize },
    MissingEquals,
    UnknownKey(String),
    InvalidIp(String),
    InvalidCidr(String),
    InvalidPort(String),
    InvalidPortRange(u16, u16),
    InvalidProto(String),
    UnknownFlag(String),
    EmptyFlags,
    InvalidBool(String),
    InvalidFlowId(String),
}

impl std::fmt::Display for FilterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLong { len, max } => write!(f, "filter length {len} exceeds max {max} bytes"),
            Self::TooManyClauses { count, max } => {
                write!(f, "filter clause count {count} exceeds max {max}")
            }
            Self::TooManyFlags { count, max } => {
                write!(f, "flags clause lists {count} flags, exceeds max {max}")
            }
            Self::MissingEquals => write!(f, "expected 'key=value' clause"),
            Self::UnknownKey(k) => write!(f, "unknown filter key '{k}'"),
            Self::InvalidIp(v) => write!(f, "invalid IPv4/CIDR value '{v}'"),
            Self::InvalidCidr(v) => write!(f, "invalid CIDR prefix length '{v}'"),
            Self::InvalidPort(v) => write!(f, "invalid port '{v}'"),
            Self::InvalidPortRange(lo, hi) => {
                write!(f, "invalid port range {lo}-{hi}: start > end")
            }
            Self::InvalidProto(v) => write!(f, "invalid protocol '{v}'"),
            Self::UnknownFlag(v) => write!(f, "unknown TCP flag '{v}'"),
            Self::EmptyFlags => write!(f, "flags= cannot be empty"),
            Self::InvalidBool(v) => write!(f, "expected 'true' or 'false', got '{v}'"),
            Self::InvalidFlowId(v) => write!(f, "invalid u32 flow id '{v}'"),
        }
    }
}

impl std::error::Error for FilterError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterClause {
    IpEither(u32, u8),
    SrcIp(u32, u8),
    DstIp(u32, u8),
    PortEither(u16, u16),
    SrcPort(u16, u16),
    DstPort(u16, u16),
    Proto(u8),
    TcpFlagsAll(u8),
    Retransmit(bool),
    FlowId(u32),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilterAst {
    pub clauses: Vec<FilterClause>,
}

impl FilterAst {
    pub fn empty() -> Self {
        Self {
            clauses: Vec::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.clauses.is_empty()
    }

    /// Parses a raw filter string via hand-written recursive descent with strict bounds.
    pub fn parse(raw: &str) -> Result<Self, FilterError> {
        if raw.len() > MAX_FILTER_BYTES {
            return Err(FilterError::TooLong {
                len: raw.len(),
                max: MAX_FILTER_BYTES,
            });
        }
        let mut cursor = ParserCursor { s: raw, pos: 0 };
        let mut clauses = Vec::new();
        cursor.parse_filter(&mut clauses)?;
        Ok(Self { clauses })
    }

    /// Conservative block-summary skip check (`false` guarantees 0 matching rows inside block).
    pub fn block_might_match(&self, block: &BlockIndexEntry) -> bool {
        for c in &self.clauses {
            match *c {
                FilterClause::Proto(p) => {
                    let bit = match p {
                        6 => 1u16 << 0,
                        17 => 1u16 << 1,
                        1 => 1u16 << 2,
                        _ => 1u16 << 3,
                    };
                    if (block.proto_summary & bit) == 0 {
                        return false;
                    }
                }
                FilterClause::TcpFlagsAll(mask) => {
                    if (block.tcp_flag_summary & u16::from(mask)) != u16::from(mask) {
                        return false;
                    }
                }
                FilterClause::Retransmit(true) => {
                    if (block.derived_summary & derived_flags::ANY_RETX_MASK) == 0 {
                        return false;
                    }
                }
                FilterClause::IpEither(..)
                | FilterClause::SrcIp(..)
                | FilterClause::DstIp(..)
                | FilterClause::PortEither(..)
                | FilterClause::SrcPort(..)
                | FilterClause::DstPort(..)
                | FilterClause::Retransmit(false)
                | FilterClause::FlowId(..) => {}
            }
        }
        true
    }

    #[inline]
    pub fn matches_row(&self, meta: &PacketMeta, flow_id: u32, derived: u8) -> bool {
        for c in &self.clauses {
            let ok = match *c {
                FilterClause::IpEither(net, pfx) => {
                    ip_matches(meta.src_ip, net, pfx) || ip_matches(meta.dst_ip, net, pfx)
                }
                FilterClause::SrcIp(net, pfx) => ip_matches(meta.src_ip, net, pfx),
                FilterClause::DstIp(net, pfx) => ip_matches(meta.dst_ip, net, pfx),
                FilterClause::PortEither(lo, hi) => {
                    (meta.src_port >= lo && meta.src_port <= hi)
                        || (meta.dst_port >= lo && meta.dst_port <= hi)
                }
                FilterClause::SrcPort(lo, hi) => meta.src_port >= lo && meta.src_port <= hi,
                FilterClause::DstPort(lo, hi) => meta.dst_port >= lo && meta.dst_port <= hi,
                FilterClause::Proto(p) => meta.proto == p,
                FilterClause::TcpFlagsAll(need) => (meta.tcp_flags & need) == need,
                FilterClause::Retransmit(want) => {
                    let has = (derived & derived_flags::ANY_RETX_MASK) != 0;
                    has == want
                }
                FilterClause::FlowId(id) => flow_id == id,
            };
            if !ok {
                return false;
            }
        }
        true
    }

    /// Evaluates flow-level predicates (`ip`/`port`/`proto`/`retransmit`/`flow`) against a `FlowSummary`.
    pub fn matches_flow(&self, f: &FlowSummary) -> bool {
        for c in &self.clauses {
            let ok = match *c {
                FilterClause::IpEither(net, pfx)
                | FilterClause::SrcIp(net, pfx)
                | FilterClause::DstIp(net, pfx) => {
                    ip_matches(f.key.addr_lo, net, pfx) || ip_matches(f.key.addr_hi, net, pfx)
                }
                FilterClause::PortEither(lo, hi)
                | FilterClause::SrcPort(lo, hi)
                | FilterClause::DstPort(lo, hi) => {
                    (f.key.port_lo >= lo && f.key.port_lo <= hi)
                        || (f.key.port_hi >= lo && f.key.port_hi <= hi)
                }
                FilterClause::Proto(p) => f.key.proto == p,
                FilterClause::Retransmit(want) => (f.total_retx() > 0) == want,
                FilterClause::TcpFlagsAll(mask) => {
                    // Only RST can be verified strictly at flow level; other TCP flags pass conservatively.
                    if (mask & 0x04) != 0 { f.rsts > 0 } else { true }
                }
                FilterClause::FlowId(id) => f.flow_id == id,
            };
            if !ok {
                return false;
            }
        }
        true
    }
}

#[inline]
pub fn ip_matches(addr: u32, net: u32, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    let mask = u32::MAX.checked_shl(u32::from(32 - prefix)).unwrap_or(0);
    (addr & mask) == (net & mask)
}

struct ParserCursor<'a> {
    s: &'a str,
    pos: usize,
}

impl<'a> ParserCursor<'a> {
    fn rest(&self) -> &'a str {
        &self.s[self.pos..]
    }

    fn skip_seps(&mut self) {
        while let Some(b) = self.s.as_bytes().get(self.pos).copied() {
            if b.is_ascii_whitespace() || b == b'&' {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn take_token(&mut self) -> &'a str {
        let start = self.pos;
        while let Some(b) = self.s.as_bytes().get(self.pos).copied() {
            if b.is_ascii_whitespace() || b == b'&' {
                break;
            }
            self.pos += 1;
        }
        &self.s[start..self.pos]
    }

    fn parse_filter(&mut self, out: &mut Vec<FilterClause>) -> Result<(), FilterError> {
        self.skip_seps();
        if self.rest().is_empty() {
            return Ok(());
        }
        let first = self.parse_clause()?;
        out.push(first);

        loop {
            self.skip_seps();
            if self.rest().is_empty() {
                break;
            }
            if out.len() >= MAX_FILTER_CLAUSES {
                return Err(FilterError::TooManyClauses {
                    count: out.len() + 1,
                    max: MAX_FILTER_CLAUSES,
                });
            }
            let next = self.parse_clause()?;
            out.push(next);
        }
        Ok(())
    }

    fn parse_clause(&mut self) -> Result<FilterClause, FilterError> {
        let tok = self.take_token();
        let Some((key, val)) = tok.split_once('=') else {
            return Err(FilterError::MissingEquals);
        };
        match key {
            "ip" => {
                let (ip, pfx) = parse_ipv4_cidr(val)?;
                Ok(FilterClause::IpEither(ip, pfx))
            }
            "src" => {
                let (ip, pfx) = parse_ipv4_cidr(val)?;
                Ok(FilterClause::SrcIp(ip, pfx))
            }
            "dst" => {
                let (ip, pfx) = parse_ipv4_cidr(val)?;
                Ok(FilterClause::DstIp(ip, pfx))
            }
            "port" => {
                let (lo, hi) = parse_port_or_range(val)?;
                Ok(FilterClause::PortEither(lo, hi))
            }
            "sport" => {
                let (lo, hi) = parse_port_or_range(val)?;
                Ok(FilterClause::SrcPort(lo, hi))
            }
            "dport" => {
                let (lo, hi) = parse_port_or_range(val)?;
                Ok(FilterClause::DstPort(lo, hi))
            }
            "proto" => Ok(FilterClause::Proto(parse_proto(val)?)),
            "flags" => Ok(FilterClause::TcpFlagsAll(parse_flags(val)?)),
            "retransmit" => Ok(FilterClause::Retransmit(parse_bool(val)?)),
            "flow" => {
                let id = val
                    .parse::<u32>()
                    .map_err(|_| FilterError::InvalidFlowId(val.to_string()))?;
                Ok(FilterClause::FlowId(id))
            }
            other => Err(FilterError::UnknownKey(other.to_string())),
        }
    }
}

fn parse_ipv4_cidr(val: &str) -> Result<(u32, u8), FilterError> {
    if let Some((ip_str, pfx_str)) = val.split_once('/') {
        let addr: Ipv4Addr = ip_str
            .parse()
            .map_err(|_| FilterError::InvalidIp(val.to_string()))?;
        let pfx = pfx_str
            .parse::<u8>()
            .map_err(|_| FilterError::InvalidCidr(pfx_str.to_string()))?;
        if pfx > 32 {
            return Err(FilterError::InvalidCidr(pfx_str.to_string()));
        }
        Ok((u32::from(addr), pfx))
    } else {
        let addr: Ipv4Addr = val
            .parse()
            .map_err(|_| FilterError::InvalidIp(val.to_string()))?;
        Ok((u32::from(addr), 32))
    }
}

fn parse_port_or_range(val: &str) -> Result<(u16, u16), FilterError> {
    if let Some((lo_s, hi_s)) = val.split_once('-') {
        let lo = lo_s
            .parse::<u16>()
            .map_err(|_| FilterError::InvalidPort(val.to_string()))?;
        let hi = hi_s
            .parse::<u16>()
            .map_err(|_| FilterError::InvalidPort(val.to_string()))?;
        if lo > hi {
            return Err(FilterError::InvalidPortRange(lo, hi));
        }
        Ok((lo, hi))
    } else {
        let p = val
            .parse::<u16>()
            .map_err(|_| FilterError::InvalidPort(val.to_string()))?;
        Ok((p, p))
    }
}

fn parse_proto(val: &str) -> Result<u8, FilterError> {
    match val.to_ascii_lowercase().as_str() {
        "tcp" => Ok(6),
        "udp" => Ok(17),
        "icmp" => Ok(1),
        _ => val
            .parse::<u8>()
            .map_err(|_| FilterError::InvalidProto(val.to_string())),
    }
}

fn parse_flags(val: &str) -> Result<u8, FilterError> {
    if val.is_empty() {
        return Err(FilterError::EmptyFlags);
    }
    let mut mask = 0u8;
    let mut count = 0usize;
    for part in val.split(',') {
        count += 1;
        if count > MAX_FLAGS_PER_CLAUSE {
            return Err(FilterError::TooManyFlags {
                count,
                max: MAX_FLAGS_PER_CLAUSE,
            });
        }
        let bit = match part.to_ascii_uppercase().as_str() {
            "FIN" => 0x01,
            "SYN" => 0x02,
            "RST" => 0x04,
            "PSH" => 0x08,
            "ACK" => 0x10,
            "URG" => 0x20,
            "ECE" => 0x40,
            "CWR" => 0x80,
            _ => return Err(FilterError::UnknownFlag(part.to_string())),
        };
        mask |= bit;
    }
    Ok(mask)
}

fn parse_bool(val: &str) -> Result<bool, FilterError> {
    match val {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(FilterError::InvalidBool(other.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn parses_full_filter_and_enforces_limits() {
        let ast = FilterAst::parse(
            "src=198.51.100.0/24 & dport=8000-8100 proto=tcp flags=SYN,ACK retransmit=true flow=42",
        )
        .expect("valid filter");
        assert_eq!(ast.clauses.len(), 6);
        assert_eq!(
            ast.clauses[0],
            FilterClause::SrcIp(u32::from(Ipv4Addr::new(198, 51, 100, 0)), 24)
        );
        assert_eq!(ast.clauses[1], FilterClause::DstPort(8000, 8100));
        assert_eq!(ast.clauses[2], FilterClause::Proto(6));
        assert_eq!(ast.clauses[3], FilterClause::TcpFlagsAll(0x12));
        assert_eq!(ast.clauses[4], FilterClause::Retransmit(true));
        assert_eq!(ast.clauses[5], FilterClause::FlowId(42));

        // Reject > 512 bytes
        let long = "ip=10.0.0.1 ".repeat(60);
        assert!(matches!(
            FilterAst::parse(&long),
            Err(FilterError::TooLong { .. })
        ));

        // Reject > 16 clauses
        let many = (0..17)
            .map(|i| format!("flow={i}"))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(matches!(
            FilterAst::parse(&many),
            Err(FilterError::TooManyClauses { .. })
        ));

        // Reject > 8 flags
        let many_flags = "flags=SYN,ACK,FIN,RST,PSH,URG,ECE,CWR,SYN";
        assert!(matches!(
            FilterAst::parse(many_flags),
            Err(FilterError::TooManyFlags { .. })
        ));

        // Reject inverted port range, bad CIDR, unknown flag, trailing junk
        assert!(FilterAst::parse("port=9000-8000").is_err());
        assert!(FilterAst::parse("ip=10.0.0.1/33").is_err());
        assert!(FilterAst::parse("flags=BOGUS").is_err());
        assert!(FilterAst::parse("garbage").is_err());
    }

    proptest! {
        #[test]
        fn arbitrary_utf8_never_panics(s in ".*") {
            let _ = FilterAst::parse(&s);
        }
    }
}
