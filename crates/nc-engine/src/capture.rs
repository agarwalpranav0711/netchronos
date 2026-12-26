//! Packet capture and offline `.pcap` replay sources.
//!
//! Day 2/3 implements a pure-Rust classic `.pcap` reader supporting both
//! little-endian and big-endian magic numbers, microsecond and nanosecond
//! timestamp resolution, strict untrusted-length bounds before allocation,
//! and monotonic timestamp clamping without requiring `libpcap`.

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
    TruncatedGlobalHeader,
    InvalidMagic([u8; 4]),
    UnsupportedLinkType(u32),
    RecordTooLarge { incl_len: u32, max: u32 },
    InclLenExceedsOrigLen { incl_len: u32, orig_len: u32 },
    TruncatedRecord,
}

impl fmt::Display for CaptureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::TruncatedGlobalHeader => write!(f, "unexpected EOF inside 24-byte pcap header"),
            Self::InvalidMagic(m) => write!(f, "invalid pcap magic: {m:02x?}"),
            Self::UnsupportedLinkType(dlt) => write!(f, "unsupported pcap linktype DLT={dlt}"),
            Self::RecordTooLarge { incl_len, max } => {
                write!(f, "pcap record incl_len {incl_len} exceeds limit {max}")
            }
            Self::InclLenExceedsOrigLen { incl_len, orig_len } => {
                write!(f, "pcap record incl_len {incl_len} > orig_len {orig_len}")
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
    prev_ts_us: Option<u64>,
    clock_clamped: u64,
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
        let p = path.as_ref();
        let meta = std::fs::metadata(p)?;
        if meta.is_dir() {
            return Err(CaptureError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("'{}' is a directory, expected a .pcap file", p.display()),
            )));
        }
        let file = File::open(p)?;
        Self::from_reader(file)
    }
}

impl<R: Read> PcapReader<R> {
    /// Creates a reader from any `std::io::Read` source and validates the 24B header.
    pub fn from_reader(reader: R) -> Result<Self, CaptureError> {
        let mut reader = BufReader::with_capacity(64 * 1024, reader);
        let mut hdr = [0u8; 24];
        if let Err(err) = reader.read_exact(&mut hdr) {
            return if err.kind() == io::ErrorKind::UnexpectedEof {
                Err(CaptureError::TruncatedGlobalHeader)
            } else {
                Err(CaptureError::Io(err))
            };
        }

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
            prev_ts_us: None,
            clock_clamped: 0,
        })
    }

    /// Global `.pcap` header metadata.
    pub const fn header(&self) -> &PcapHeader {
        &self.header
    }

    /// Number of packets whose backward timestamp was clamped to remain monotonic.
    pub const fn clock_clamped(&self) -> u64 {
        self.clock_clamped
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

        // Enforce strict upper bounds BEFORE allocating/resizing `scratch`.
        let max_allowed = if self.header.snaplen == 0 {
            MAX_PCAP_RECORD_BYTES
        } else {
            self.header.snaplen.min(MAX_PCAP_RECORD_BYTES)
        };
        if incl_len > max_allowed {
            return Err(CaptureError::RecordTooLarge {
                incl_len,
                max: max_allowed,
            });
        }
        if incl_len > orig_len {
            return Err(CaptureError::InclLenExceedsOrigLen { incl_len, orig_len });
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
        let raw_ts_us = ts_sec.saturating_mul(1_000_000).saturating_add(sub_us);
        let ts_us = match self.prev_ts_us {
            Some(prev) if raw_ts_us < prev => {
                self.clock_clamped += 1;
                prev
            }
            _ => raw_ts_us,
        };
        self.prev_ts_us = Some(ts_us);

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

    fn build_pcap_header(magic: [u8; 4], endian: Endianness, snaplen: u32, dlt: u32) -> Vec<u8> {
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
        out.extend_from_slice(&u32_bytes(snaplen));
        out.extend_from_slice(&u32_bytes(dlt));
        out
    }

    fn push_record(
        out: &mut Vec<u8>,
        endian: Endianness,
        ts_sec: u32,
        ts_subsec: u32,
        incl_len: u32,
        orig_len: u32,
        pkt: &[u8],
    ) {
        let u32_bytes = |v: u32| match endian {
            Endianness::Little => v.to_le_bytes(),
            Endianness::Big => v.to_be_bytes(),
        };
        out.extend_from_slice(&u32_bytes(ts_sec));
        out.extend_from_slice(&u32_bytes(ts_subsec));
        out.extend_from_slice(&u32_bytes(incl_len));
        out.extend_from_slice(&u32_bytes(orig_len));
        out.extend_from_slice(pkt);
    }

    #[test]
    fn reads_le_micro_and_be_nano_headers() {
        let sample = [0xAAu8; 20];

        let mut le_bytes =
            build_pcap_header([0xd4, 0xc3, 0xb2, 0xa1], Endianness::Little, 65535, 1);
        push_record(
            &mut le_bytes,
            Endianness::Little,
            10,
            500_000,
            20,
            20,
            &sample,
        );
        let mut le = PcapReader::from_reader(Cursor::new(le_bytes)).unwrap();
        assert_eq!(le.header().endianness, Endianness::Little);
        assert!(!le.header().nanosecond);
        assert_eq!(le.header().link_type, LinkType::Ethernet);
        let pkt = le.next_packet().unwrap().unwrap();
        assert_eq!(pkt.ts_us, 10_500_000);
        assert_eq!(pkt.wire_len, 20);
        assert_eq!(pkt.data, &sample);
        assert!(le.next_packet().unwrap().is_none());

        let mut be_bytes = build_pcap_header([0xa1, 0xb2, 0x3c, 0x4d], Endianness::Big, 65535, 276);
        push_record(&mut be_bytes, Endianness::Big, 10, 500_000, 20, 20, &sample);
        let mut be = PcapReader::from_reader(Cursor::new(be_bytes)).unwrap();
        assert_eq!(be.header().endianness, Endianness::Big);
        assert!(be.header().nanosecond);
        assert_eq!(be.header().link_type, LinkType::LinuxSll2);
        let pkt = be.next_packet().unwrap().unwrap();
        assert_eq!(pkt.ts_us, 10_000_500);
        assert!(be.next_packet().unwrap().is_none());
    }

    #[test]
    fn rejects_corrupt_headers_and_absurd_lengths_without_allocating() {
        // Unknown magic
        let mut bad_magic = build_pcap_header([1, 2, 3, 4], Endianness::Little, 240, 1);
        bad_magic.resize(24, 0);
        assert!(matches!(
            PcapReader::from_reader(Cursor::new(bad_magic)),
            Err(CaptureError::InvalidMagic([1, 2, 3, 4]))
        ));

        // Truncated global header
        assert!(matches!(
            PcapReader::from_reader(Cursor::new(vec![0xd4, 0xc3, 0xb2])),
            Err(CaptureError::TruncatedGlobalHeader)
        ));

        // incl_len > snaplen (even when incl_len < MAX_PCAP_RECORD_BYTES)
        let mut over_snap = build_pcap_header([0xd4, 0xc3, 0xb2, 0xa1], Endianness::Little, 240, 1);
        push_record(&mut over_snap, Endianness::Little, 1, 0, 512, 512, &[]);
        let mut r = PcapReader::from_reader(Cursor::new(over_snap)).unwrap();
        assert!(matches!(
            r.next_packet(),
            Err(CaptureError::RecordTooLarge {
                incl_len: 512,
                max: 240
            })
        ));

        // incl_len = u32::MAX must error without allocating
        let mut absurd = build_pcap_header([0xd4, 0xc3, 0xb2, 0xa1], Endianness::Little, 0, 1);
        push_record(
            &mut absurd,
            Endianness::Little,
            1,
            0,
            u32::MAX,
            u32::MAX,
            &[],
        );
        let mut r2 = PcapReader::from_reader(Cursor::new(absurd)).unwrap();
        assert!(matches!(
            r2.next_packet(),
            Err(CaptureError::RecordTooLarge {
                incl_len: u32::MAX,
                max: MAX_PCAP_RECORD_BYTES
            })
        ));

        // incl_len > orig_len
        let mut over_orig = build_pcap_header([0xd4, 0xc3, 0xb2, 0xa1], Endianness::Little, 240, 1);
        push_record(&mut over_orig, Endianness::Little, 1, 0, 100, 60, &[]);
        let mut r3 = PcapReader::from_reader(Cursor::new(over_orig)).unwrap();
        assert!(matches!(
            r3.next_packet(),
            Err(CaptureError::InclLenExceedsOrigLen {
                incl_len: 100,
                orig_len: 60
            })
        ));

        // Truncated record header & truncated record payload
        let mut trunc_rec_hdr =
            build_pcap_header([0xd4, 0xc3, 0xb2, 0xa1], Endianness::Little, 240, 1);
        trunc_rec_hdr.extend_from_slice(&[0u8; 8]);
        let mut r4 = PcapReader::from_reader(Cursor::new(trunc_rec_hdr)).unwrap();
        assert!(matches!(
            r4.next_packet(),
            Err(CaptureError::TruncatedRecord)
        ));

        let mut trunc_payload =
            build_pcap_header([0xd4, 0xc3, 0xb2, 0xa1], Endianness::Little, 240, 1);
        push_record(
            &mut trunc_payload,
            Endianness::Little,
            1,
            0,
            20,
            20,
            &[1, 2, 3],
        );
        let mut r5 = PcapReader::from_reader(Cursor::new(trunc_payload)).unwrap();
        assert!(matches!(
            r5.next_packet(),
            Err(CaptureError::TruncatedRecord)
        ));
    }

    #[test]
    fn clamps_backward_timestamps_monotonically_and_counts_clamps() {
        let sample = [0xAAu8; 20];
        let mut bytes = build_pcap_header([0xd4, 0xc3, 0xb2, 0xa1], Endianness::Little, 240, 1);
        push_record(&mut bytes, Endianness::Little, 100, 500, 20, 20, &sample);
        push_record(&mut bytes, Endianness::Little, 99, 0, 20, 20, &sample); // backward jump
        push_record(&mut bytes, Endianness::Little, 100, 600, 20, 20, &sample);

        let mut r = PcapReader::from_reader(Cursor::new(bytes)).unwrap();
        assert_eq!(r.next_packet().unwrap().unwrap().ts_us, 100_000_500);
        assert_eq!(r.next_packet().unwrap().unwrap().ts_us, 100_000_500);
        assert_eq!(r.next_packet().unwrap().unwrap().ts_us, 100_000_600);
        assert_eq!(r.clock_clamped(), 1);
    }
}
