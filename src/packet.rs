use std::fmt;

use crate::error::{Result, UdptlError};

/// Maximum UDPTL packet size (typical T.38 max datagram).
pub const MAX_UDPTL_PACKET_SIZE: usize = 512;

/// Error recovery data carried in a UDPTL packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorRecovery {
    /// Redundancy mode — copies of recent IFP packets.
    Redundancy(Vec<Vec<u8>>),
    /// FEC mode — XOR parity entries over `span` prior packets.
    Fec { span: u16, entries: Vec<Vec<u8>> },
}

impl Default for ErrorRecovery {
    fn default() -> Self {
        Self::Redundancy(Vec::new())
    }
}

impl fmt::Display for ErrorRecovery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Redundancy(r) => write!(f, "redundancy({})", r.len()),
            Self::Fec { span, entries } => {
                write!(f, "fec(span={}, entries={})", span, entries.len())
            }
        }
    }
}

/// A parsed UDPTL packet (ITU-T T.38, Section 9.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdptlPacket {
    /// Sequence number (0–65535, wraps).
    pub seq_number: u16,
    /// Primary IFP payload.
    pub primary_ifp: Vec<u8>,
    /// Error recovery section (redundancy or FEC).
    pub error_recovery: ErrorRecovery,
}

impl UdptlPacket {
    /// Create a new packet with default (empty redundancy) error recovery.
    pub fn new(seq_number: u16, primary_ifp: Vec<u8>) -> Self {
        Self {
            seq_number,
            primary_ifp,
            error_recovery: ErrorRecovery::default(),
        }
    }

    /// Create a packet with redundancy error recovery.
    pub fn with_redundancy(seq_number: u16, primary_ifp: Vec<u8>, redundant: Vec<Vec<u8>>) -> Self {
        Self {
            seq_number,
            primary_ifp,
            error_recovery: ErrorRecovery::Redundancy(redundant),
        }
    }

    /// Create a packet with FEC error recovery.
    pub fn with_fec(
        seq_number: u16,
        primary_ifp: Vec<u8>,
        span: u16,
        entries: Vec<Vec<u8>>,
    ) -> Self {
        Self {
            seq_number,
            primary_ifp,
            error_recovery: ErrorRecovery::Fec { span, entries },
        }
    }

    /// Convenience accessor for redundant IFP packets.
    /// Returns an empty slice if the packet uses FEC mode.
    pub fn redundant_ifps(&self) -> &[Vec<u8>] {
        match &self.error_recovery {
            ErrorRecovery::Redundancy(v) => v,
            ErrorRecovery::Fec { .. } => &[],
        }
    }

    /// Decode a UDPTL packet from wire bytes.
    ///
    /// Parses ASN.1 PER BASIC-ALIGNED encoding per ITU-T T.38 Annex A/C.
    pub fn decode(data: &[u8]) -> Result<Self> {
        if data.len() < 3 {
            return Err(UdptlError::PacketTooShort { len: data.len() });
        }

        let mut pos = 0;

        // Sequence number: 2 bytes big-endian (constrained INTEGER 0..65535)
        let seq_number = u16::from_be_bytes([data[pos], data[pos + 1]]);
        pos += 2;

        // Primary IFP: open type (length determinant + data)
        let (primary_ifp, new_pos) = decode_primary_ifp(data, pos)?;
        pos = new_pos;

        // Error recovery CHOICE byte
        if pos >= data.len() {
            return Err(UdptlError::PacketTooShort { len: data.len() });
        }
        let choice_byte = data[pos];
        pos += 1;

        let error_recovery = if (choice_byte & 0x80) == 0 {
            // Redundancy mode: count as length determinant, then count × open type
            let (count, len_bytes) = decode_length(data, pos)?;
            pos += len_bytes;

            let mut redundant = Vec::with_capacity(count);
            for i in 0..count {
                let (pkt, new_pos) = decode_open_type_indexed(data, pos, i)?;
                pos = new_pos;
                redundant.push(pkt);
            }
            ErrorRecovery::Redundancy(redundant)
        } else {
            // FEC mode: span as unconstrained integer, entries count, entries × open type
            // Unconstrained integer: 1-byte length prefix, then value bytes
            if pos >= data.len() {
                return Err(UdptlError::TruncatedLength { offset: pos });
            }
            let span_len = data[pos] as usize;
            pos += 1;

            if pos + span_len > data.len() {
                return Err(UdptlError::TruncatedFecData { index: 0 });
            }
            let mut span: u16 = 0;
            for &b in &data[pos..pos + span_len] {
                span = (span << 8) | b as u16;
            }
            pos += span_len;

            // Entries count: PER length determinant (SEQUENCE OF count per X.691 §10.9)
            let (entry_count, len_bytes) = decode_length(data, pos)?;
            pos += len_bytes;

            let mut entries = Vec::with_capacity(entry_count);
            for i in 0..entry_count {
                let (entry, new_pos) = decode_open_type_fec(data, pos, i)?;
                pos = new_pos;
                entries.push(entry);
            }
            ErrorRecovery::Fec { span, entries }
        };

        // End-of-packet validation: reject trailing bytes (per SpanDSP)
        if pos != data.len() {
            return Err(UdptlError::TrailingBytes {
                count: data.len() - pos,
            });
        }

        Ok(UdptlPacket {
            seq_number,
            primary_ifp,
            error_recovery,
        })
    }

    /// Encode this packet to wire bytes.
    ///
    /// Produces ASN.1 PER BASIC-ALIGNED encoding per ITU-T T.38 Annex A/C.
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(MAX_UDPTL_PACKET_SIZE);

        // Sequence number: 2 bytes big-endian
        buf.extend_from_slice(&self.seq_number.to_be_bytes());

        // Primary IFP as open type
        encode_open_type(&mut buf, &self.primary_ifp);

        match &self.error_recovery {
            ErrorRecovery::Redundancy(redundant) => {
                // CHOICE byte: 0x00 = redundancy
                buf.push(0x00);
                // Count as length determinant
                encode_length(&mut buf, redundant.len());
                // Each redundant packet as open type
                for pkt in redundant {
                    encode_open_type(&mut buf, pkt);
                }
            }
            ErrorRecovery::Fec { span, entries } => {
                // CHOICE byte: 0x80 = FEC
                buf.push(0x80);
                // Span as unconstrained integer: length prefix + value bytes
                if *span > 255 {
                    buf.push(0x02);
                    buf.push((*span >> 8) as u8);
                    buf.push(*span as u8);
                } else {
                    buf.push(0x01);
                    buf.push(*span as u8);
                }
                // Entries count: PER length determinant (SEQUENCE OF count per X.691 §10.9)
                encode_length(&mut buf, entries.len());
                // Each FEC entry as open type
                for entry in entries {
                    encode_open_type(&mut buf, entry);
                }
            }
        }

        buf
    }
}

impl TryFrom<&[u8]> for UdptlPacket {
    type Error = UdptlError;

    fn try_from(data: &[u8]) -> Result<Self> {
        Self::decode(data)
    }
}

impl fmt::Display for UdptlPacket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.error_recovery {
            ErrorRecovery::Redundancy(r) => write!(
                f,
                "UDPTL seq={} primary={}B redundant={}",
                self.seq_number,
                self.primary_ifp.len(),
                r.len()
            ),
            ErrorRecovery::Fec { span, entries } => write!(
                f,
                "UDPTL seq={} primary={}B fec(span={}, entries={})",
                self.seq_number,
                self.primary_ifp.len(),
                span,
                entries.len()
            ),
        }
    }
}

// ---------------------------------------------------------------------------
// ASN.1 PER helpers (private)
// ---------------------------------------------------------------------------

/// Decode an ASN.1 PER length determinant.
///
/// - Short form (0–127): 1 byte, bit 7 = 0, bits 0–6 = length
/// - Long form (128–16383): 2 bytes, bits 15–14 = 10, bits 0–13 = length
///
/// Returns (length, bytes_consumed).
fn decode_length(data: &[u8], pos: usize) -> Result<(usize, usize)> {
    if pos >= data.len() {
        return Err(UdptlError::TruncatedLength { offset: pos });
    }
    let first = data[pos];
    if first & 0x80 == 0 {
        // Short form: 1 byte, 0–127
        Ok((first as usize, 1))
    } else {
        // Long form: 2 bytes, bits 13–0 = length
        if pos + 1 >= data.len() {
            return Err(UdptlError::TruncatedLength { offset: pos });
        }
        let len = ((first as usize & 0x3F) << 8) | data[pos + 1] as usize;
        Ok((len, 2))
    }
}

/// Encode an ASN.1 PER length determinant.
fn encode_length(buf: &mut Vec<u8>, len: usize) {
    if len < 128 {
        buf.push(len as u8);
    } else {
        // Set bit 15 = 1, bit 14 = 0, bits 0–13 = length
        buf.push(0x80 | ((len >> 8) & 0x3F) as u8);
        buf.push((len & 0xFF) as u8);
    }
}

/// Decode the primary IFP open type (length determinant + data).
/// Returns (data, new_position).
fn decode_primary_ifp(data: &[u8], pos: usize) -> Result<(Vec<u8>, usize)> {
    let (len, len_bytes) = decode_length(data, pos)?;
    let start = pos + len_bytes;
    if start + len > data.len() {
        return Err(UdptlError::TruncatedPrimaryIfp {
            needed: len,
            available: if start <= data.len() {
                data.len() - start
            } else {
                0
            },
        });
    }
    Ok((data[start..start + len].to_vec(), start + len))
}

/// Decode an open type for a redundant packet at the given index.
fn decode_open_type_indexed(data: &[u8], pos: usize, index: usize) -> Result<(Vec<u8>, usize)> {
    let (len, len_bytes) = decode_length(data, pos)?;
    let start = pos + len_bytes;
    if start + len > data.len() {
        return Err(UdptlError::TruncatedRedundantPacket { index });
    }
    Ok((data[start..start + len].to_vec(), start + len))
}

/// Decode an open type for a FEC entry at the given index.
fn decode_open_type_fec(data: &[u8], pos: usize, index: usize) -> Result<(Vec<u8>, usize)> {
    let (len, len_bytes) = decode_length(data, pos)?;
    let start = pos + len_bytes;
    if start + len > data.len() {
        return Err(UdptlError::TruncatedFecData { index });
    }
    Ok((data[start..start + len].to_vec(), start + len))
}

/// Encode an ASN.1 open type.
///
/// Per ASN.1 rule 10.1, zero-length data encodes as a single 0x00 byte
/// (length determinant = 0). Non-zero-length data: length determinant + data.
fn encode_open_type(buf: &mut Vec<u8>, data: &[u8]) {
    encode_length(buf, data.len());
    buf.extend_from_slice(data);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encode_decode_roundtrip() {
        let primary = vec![0x01, 0x02, 0x03, 0x04];
        let redundant = vec![vec![0xAA, 0xBB], vec![0xCC]];
        let pkt = UdptlPacket::with_redundancy(42, primary.clone(), redundant);
        let encoded = pkt.encode();
        let decoded = UdptlPacket::decode(&encoded).expect("roundtrip decode failed");

        assert_eq!(decoded.seq_number, 42);
        assert_eq!(decoded.primary_ifp, primary);
        assert_eq!(decoded.redundant_ifps().len(), 2);
        assert_eq!(decoded.redundant_ifps()[0], vec![0xAA, 0xBB]);
        assert_eq!(decoded.redundant_ifps()[1], vec![0xCC]);
    }

    #[test]
    fn test_encode_format_matches_spandsp() {
        // Verify byte-level encoding matches SpanDSP's udptl_build_packet format
        let encoded = UdptlPacket::with_redundancy(1, vec![0xAB], vec![]).encode();
        // seq=1(2B) + len=1(1B) + data=0xAB(1B) + choice=0x00(1B) + count=0(1B)
        assert_eq!(encoded, &[0x00, 0x01, 0x01, 0xAB, 0x00, 0x00]);

        let encoded = UdptlPacket::with_redundancy(0, vec![0x01], vec![vec![0xFF]]).encode();
        // seq=0(2B) + len=1(1B) + data(1B) + choice(1B) + count=1(1B) + red_len=1(1B) + red_data(1B)
        assert_eq!(encoded, &[0x00, 0x00, 0x01, 0x01, 0x00, 0x01, 0x01, 0xFF]);
    }

    #[test]
    fn test_encode_decode_no_redundancy() {
        let primary = vec![0xFF; 100];
        let pkt = UdptlPacket::with_redundancy(0, primary.clone(), vec![]);
        let encoded = pkt.encode();
        let decoded = UdptlPacket::decode(&encoded).expect("decode with no redundancy failed");

        assert_eq!(decoded.seq_number, 0);
        assert_eq!(decoded.primary_ifp, primary);
        assert_eq!(decoded.redundant_ifps().len(), 0);
    }

    #[test]
    fn test_parse_too_short() {
        // Less than 3 bytes (seq + at least 1 length byte)
        assert!(UdptlPacket::decode(&[0x00]).is_err());
        assert!(UdptlPacket::decode(&[0x00, 0x01]).is_err());
        // Length says 5 bytes but no data follows
        assert!(UdptlPacket::decode(&[0x00, 0x01, 0x05]).is_err());
        // Long-form length determinant truncated (0x80 needs a second byte)
        assert!(UdptlPacket::decode(&[0x00, 0x01, 0x80]).is_err());
    }

    #[test]
    fn test_parse_spandsp_format() {
        // Hand-craft a packet in SpanDSP format and verify we parse it
        // seq=5, primary=[0x01,0x02], redundancy with 1 packet [0xAA]
        let data = &[
            0x00, 0x05, // seq = 5
            0x02, // primary length = 2
            0x01, 0x02, // primary data
            0x00, // CHOICE = redundancy
            0x01, // count = 1
            0x01, // redundant[0] length = 1
            0xAA, // redundant[0] data
        ];
        let decoded = UdptlPacket::decode(data).expect("SpanDSP format decode failed");
        assert_eq!(decoded.seq_number, 5);
        assert_eq!(decoded.primary_ifp, &[0x01, 0x02]);
        assert_eq!(decoded.redundant_ifps().len(), 1);
        assert_eq!(decoded.redundant_ifps()[0], &[0xAA]);
    }

    #[test]
    fn test_sequence_wrap() {
        let pkt = UdptlPacket::with_redundancy(65535, vec![0x01], vec![]);
        let encoded = pkt.encode();
        let decoded = UdptlPacket::decode(&encoded).expect("sequence wrap decode failed");
        assert_eq!(decoded.seq_number, 65535);
    }

    #[test]
    fn test_empty_primary() {
        let pkt = UdptlPacket::with_redundancy(1, vec![], vec![]);
        let encoded = pkt.encode();
        let decoded = UdptlPacket::decode(&encoded).expect("empty primary decode failed");
        assert_eq!(decoded.seq_number, 1);
        assert!(decoded.primary_ifp.is_empty());
    }

    #[test]
    fn test_fec_encode_decode_roundtrip() {
        let primary = vec![0x01, 0x02, 0x03];
        let fec_entries = vec![vec![0xAA, 0xBB], vec![0xCC, 0xDD]];
        let pkt = UdptlPacket::with_fec(10, primary.clone(), 3, fec_entries.clone());
        let encoded = pkt.encode();
        let decoded = UdptlPacket::decode(&encoded).expect("FEC roundtrip decode failed");

        assert_eq!(decoded.seq_number, 10);
        assert_eq!(decoded.primary_ifp, primary);
        match &decoded.error_recovery {
            ErrorRecovery::Fec { span, entries } => {
                assert_eq!(*span, 3);
                assert_eq!(entries.len(), 2);
                assert_eq!(entries[0], vec![0xAA, 0xBB]);
                assert_eq!(entries[1], vec![0xCC, 0xDD]);
            }
            _ => panic!("expected FEC error recovery"),
        }
    }

    #[test]
    fn test_trailing_bytes_rejected() {
        // Valid packet with an extra trailing byte
        let mut encoded = UdptlPacket::with_redundancy(1, vec![0xAB], vec![]).encode();
        encoded.push(0xFF);
        let err = UdptlPacket::decode(&encoded).unwrap_err();
        assert!(
            matches!(err, UdptlError::TrailingBytes { count: 1 }),
            "expected TrailingBytes, got: {err:?}"
        );
    }

    #[test]
    fn test_zero_length_open_type() {
        // Zero-length primary IFP should encode as single 0x00 length byte
        let pkt = UdptlPacket::with_redundancy(0, vec![], vec![]);
        let encoded = pkt.encode();
        // seq=0(2B) + len=0(1B: 0x00) + choice=0x00(1B) + count=0(1B)
        assert_eq!(encoded, &[0x00, 0x00, 0x00, 0x00, 0x00]);

        let decoded = UdptlPacket::decode(&encoded).unwrap();
        assert!(decoded.primary_ifp.is_empty());
    }

    #[test]
    fn test_try_from_slice() {
        let data = &[
            0x00, 0x01, // seq = 1
            0x01, 0xAB, // primary = [0xAB]
            0x00, // CHOICE = redundancy
            0x00, // count = 0
        ];
        let pkt = UdptlPacket::try_from(data.as_slice()).unwrap();
        assert_eq!(pkt.seq_number, 1);
        assert_eq!(pkt.primary_ifp, &[0xAB]);
    }

    #[test]
    fn test_display() {
        let pkt = UdptlPacket::with_redundancy(42, vec![0; 128], vec![vec![], vec![], vec![]]);
        let s = pkt.to_string();
        assert_eq!(s, "UDPTL seq=42 primary=128B redundant=3");

        let pkt = UdptlPacket::with_fec(10, vec![0; 64], 3, vec![vec![], vec![]]);
        let s = pkt.to_string();
        assert_eq!(s, "UDPTL seq=10 primary=64B fec(span=3, entries=2)");
    }
}
