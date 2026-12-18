//! Packet capture and offline `.pcap` replay sources.
//!
//! Day 2 implements a pure-Rust classic `.pcap` reader supporting both
//! little-endian and big-endian magic numbers as well as microsecond and
//! nanosecond timestamp resolution, without requiring `libpcap`.

use nc_parse::LinkType;
use std::fmt;
use std::fs::File;
use std::io::{self, BufReader, Read};
use std::path::Path;

/// Maximum per-record captured byte length accepted from untrusted `.pcap` files.
pub const MAX_PCAP_RECORD_BYTES: u32 = 262_144;

/// Byte order of `.pcap` headers read from the global magic number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endianness {
    Little,
    Big,
}

/// Global header metadata parsed from the 24-byte `.pcap` file header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PcapHeader {
    pub endianness: Endianness,
    pub nanosecond: bool,
    pub version_major: u16,
    pub version_minor: u16,
    pub snaplen: u32,
    pub network_raw: u32,
    pub link_type: LinkType,
}

/// Errors produced while opening or streaming a classic `.pcap` capture file.
#[derive(Debug)]
pub enum CaptureError {
    Io(io::Error),
    InvalidMagic([u8; 4]),
    UnsupportedLinkType(u32),
    RecordTooLarge { incl_len: u32, max: u32 },
    TruncatedRecord,
}

impl fmt::Display for CaptureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::InvalidMagic(m) => write!(f, "invalid pcap magic: {m:02x?}"),
            Self::UnsupportedLinkType(dlt) => write!(f, "unsupported pcap linktype DLT={dlt}"),
            Self::RecordTooLarge { incl_len, max } => {
                write!(
                    f,
                    "pcap record incl_len {incl_len} exceeds safety limit {max}"
                )
            }
            Self::TruncatedRecord => write!(f, "unexpected EOF inside pcap packet record"),
        }
    }
}

impl std::error::Error for CaptureError {}

impl From<io::Error> for CaptureError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Streaming reader over classic `.pcap` files (no per-packet heap allocations).
pub struct PcapReader<R: Read> {
    reader: BufReader<R>,
    header: PcapHeader,
    scratch: Vec<u8>,
}

/// Borrowed view of a single `.pcap` packet record backed by `PcapReader`'s buffer.
///
/// Rust note: Returning `&[u8]` tied to `&mut self` lets the reader reuse one
/// internal `Vec<u8>` across millions of packets without allocating per packet.
pub struct RawPcapPacket<'a> {
    pub ts_us: u64,
    pub wire_len: u32,
    pub data: &'a [u8],
}

impl PcapReader<File> {
    /// Opens a `.pcap` file from disk and parses its 24-byte global header.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CaptureError> {
        let file = File::open(path)?;
        Self::from_reader(file)
    }
}

impl<R: Read> PcapReader<R> {
    /// Creates a reader from any `std::io::Read` source and validates the 24B header.
    pub fn from_reader(reader: R) -> Result<Self, CaptureError> {
        let mut reader = BufReader::with_capacity(64 * 1024, reader);
        let mut hdr = [0u8; 24];
        reader.read_exact(&mut hdr)?;

        let magic: [u8; 4] = [hdr[0], hdr[1], hdr[2], hdr[3]];
        let (endianness, nanosecond) = match magic {
            [0xd4, 0xc3, 0xb2, 0xa1] => (Endianness::Little, false),
            [0x4d, 0x3c, 0xb2, 0xa1] => (Endianness::Little, true),
            [0xa1, 0xb2, 0xc3, 0xd4] => (Endianness::Big, false),
            [0xa1, 0xb2, 0x3c, 0x4d] => (Endianness::Big, true),
            other => return Err(CaptureError::InvalidMagic(other)),
        };

        let version_major = read_u16([hdr[4], hdr[5]], endianness);
        let version_minor = read_u16([hdr[6], hdr[7]], endianness);
        let snaplen = read_u32([hdr[16], hdr[17], hdr[18], hdr[19]], endianness);
        let network_raw = read_u32([hdr[20], hdr[21], hdr[22], hdr[23]], endianness);

        let link_type = LinkType::from_pcap_dlt(network_raw)
            .ok_or(CaptureError::UnsupportedLinkType(network_raw))?;

        Ok(Self {
            reader,
            header: PcapHeader {
                endianness,
                nanosecond,
                version_major,
                version_minor,
                snaplen,
                network_raw,
                link_type,
            },
            scratch: Vec::with_capacity(2048),
        })
    }

    /// Global `.pcap` header metadata.
    pub const fn header(&self) -> &PcapHeader {
        &self.header
    }

    /// Reads the next packet record into internal storage; returns `Ok(None)` on clean EOF.
    pub fn next_packet(&mut self) -> Result<Option<RawPcapPacket<'_>>, CaptureError> {
        let mut rec = [0u8; 16];
        match read_exact_or_clean_eof(&mut self.reader, &mut rec)? {
            ReadStatus::CleanEof => return Ok(None),
            ReadStatus::Full => {}
        }

        let e = self.header.endianness;
        let ts_sec = read_u32([rec[0], rec[1], rec[2], rec[3]], e) as u64;
        let ts_subsec = read_u32([rec[4], rec[5], rec[6], rec[7]], e) as u64;
        let incl_len = read_u32([rec[8], rec[9], rec[10], rec[11]], e);
        let orig_len = read_u32([rec[12], rec[13], rec[14], rec[15]], e);

        if incl_len > MAX_PCAP_RECORD_BYTES {
            return Err(CaptureError::RecordTooLarge {
                incl_len,
                max: MAX_PCAP_RECORD_BYTES,
            });
        }

        let payload_len = incl_len as usize;
        self.scratch.resize(payload_len, 0);
        if let Err(err) = self.reader.read_exact(&mut self.scratch) {
            return if err.kind() == io::ErrorKind::UnexpectedEof {
                Err(CaptureError::TruncatedRecord)
            } else {
                Err(CaptureError::Io(err))
            };
        }

        let sub_us = if self.header.nanosecond {
            ts_subsec / 1_000
        } else {
            ts_subsec
        };
        let ts_us = ts_sec.saturating_mul(1_000_000).saturating_add(sub_us);

        Ok(Some(RawPcapPacket {
            ts_us,
            wire_len: orig_len,
            data: &self.scratch,
        }))
    }
}

enum ReadStatus {
    CleanEof,
    Full,
}

fn read_exact_or_clean_eof<R: Read>(
    reader: &mut R,
    buf: &mut [u8],
) -> Result<ReadStatus, CaptureError> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => {
                return if filled == 0 {
                    Ok(ReadStatus::CleanEof)
                } else {
                    Err(CaptureError::TruncatedRecord)
                };
            }
            Ok(n) => filled += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(CaptureError::Io(err)),
        }
    }
    Ok(ReadStatus::Full)
}

#[inline]
const fn read_u16(b: [u8; 2], e: Endianness) -> u16 {
    match e {
        Endianness::Little => u16::from_le_bytes(b),
        Endianness::Big => u16::from_be_bytes(b),
    }
}

#[inline]
const fn read_u32(b: [u8; 4], e: Endianness) -> u32 {
    match e {
        Endianness::Little => u32::from_le_bytes(b),
        Endianness::Big => u32::from_be_bytes(b),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn build_pcap(magic: [u8; 4], endian: Endianness, dlt: u32, pkt: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&magic);
        let u16_bytes = |v: u16| match endian {
            Endianness::Little => v.to_le_bytes(),
            Endianness::Big => v.to_be_bytes(),
        };
        let u32_bytes = |v: u32| match endian {
            Endianness::Little => v.to_le_bytes(),
            Endianness::Big => v.to_be_bytes(),
        };
        out.extend_from_slice(&u16_bytes(2));
        out.extend_from_slice(&u16_bytes(4));
        out.extend_from_slice(&u32_bytes(0));
        out.extend_from_slice(&u32_bytes(0));
        out.extend_from_slice(&u32_bytes(65535));
        out.extend_from_slice(&u32_bytes(dlt));

        out.extend_from_slice(&u32_bytes(10));
        out.extend_from_slice(&u32_bytes(500_000));
        out.extend_from_slice(&u32_bytes(pkt.len() as u32));
        out.extend_from_slice(&u32_bytes(pkt.len() as u32));
        out.extend_from_slice(pkt);
        out
    }

    #[test]
    fn reads_le_micro_and_be_nano_headers() {
        let sample = [0xAAu8; 20];

        let le_bytes = build_pcap([0xd4, 0xc3, 0xb2, 0xa1], Endianness::Little, 1, &sample);
        let mut le = PcapReader::from_reader(Cursor::new(le_bytes)).unwrap();
        assert_eq!(le.header().endianness, Endianness::Little);
        assert!(!le.header().nanosecond);
        assert_eq!(le.header().link_type, LinkType::Ethernet);
        let pkt = le.next_packet().unwrap().unwrap();
        assert_eq!(pkt.ts_us, 10_500_000);
        assert_eq!(pkt.wire_len, 20);
        assert_eq!(pkt.data, &sample);
        assert!(le.next_packet().unwrap().is_none());

        let be_bytes = build_pcap([0xa1, 0xb2, 0x3c, 0x4d], Endianness::Big, 276, &sample);
        let mut be = PcapReader::from_reader(Cursor::new(be_bytes)).unwrap();
        assert_eq!(be.header().endianness, Endianness::Big);
        assert!(be.header().nanosecond);
        assert_eq!(be.header().link_type, LinkType::LinuxSll2);
        let pkt = be.next_packet().unwrap().unwrap();
        assert_eq!(pkt.ts_us, 10_000_500);
        assert!(be.next_packet().unwrap().is_none());
    }
}
