//! Cleartext QUIC long headers shared by transparent sniffing and UDP flow correlation.
use super::{read_length, take};

const MAX_CONNECTION_ID: usize = 20;

pub(crate) struct LongHeader<'a> {
    pub version: u32,
    pub scid: &'a [u8],
    pub dcid: &'a [u8],
    pub initial: bool,
    pub number_start: usize,
    pub end: usize,
}

impl<'a> LongHeader<'a> {
    pub fn parse(wire: &'a [u8]) -> Option<Self> {
        Self::parse_header(wire, true)
    }

    /// After a client Initial, RFC 9287 permits the peer to grease the fixed
    /// bit. The caller checks the outstanding client CID and version.
    pub fn parse_response(wire: &'a [u8]) -> Option<Self> {
        Self::parse_header(wire, false)
    }

    fn parse_header(wire: &'a [u8], require_fixed_bit: bool) -> Option<Self> {
        let mut data = wire;
        let flags = take(&mut data, 1)?[0];
        if flags & 0x80 == 0 || (require_fixed_bit && flags & 0x40 == 0) {
            return None;
        }
        let version = u32::from_be_bytes(take(&mut data, 4)?.try_into().ok()?);
        let (initial_type, retry_type) = match version {
            0xff00_001d | 1 => (0x00, 0x30),
            0x6b33_43cf => (0x10, 0x00),
            _ => return None,
        };
        let (dcid, scid) = connection_ids(&mut data)?;
        if dcid.is_empty() {
            return None;
        }

        let packet_type = flags & 0x30;
        let initial = packet_type == initial_type;
        if initial {
            let token_len = usize::try_from(read_varint(&mut data)?).ok()?;
            take(&mut data, token_len)?;
        }
        let length = if packet_type == retry_type {
            data.len() // Retry has no Length field.
        } else {
            usize::try_from(read_varint(&mut data)?).ok()?
        };
        let number_start = wire.len() - data.len();
        if length > data.len() || (initial && length < 20) {
            return None;
        }
        Some(Self {
            version,
            scid,
            dcid,
            initial,
            number_start,
            end: number_start + length,
        })
    }
}

/// Version negotiation echoes both client connection IDs and lists the
/// available versions. Its unused header bits, including the fixed bit, vary.
pub(crate) fn negotiated_versions(wire: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    if *wire.first()? & 0x80 == 0 || wire.get(1..5)? != [0; 4] {
        return None;
    }
    let mut data = &wire[5..];
    let (dcid, scid) = connection_ids(&mut data)?;
    (!data.is_empty() && data.len() % 4 == 0).then_some((dcid, scid, data))
}

fn connection_ids<'a>(data: &mut &'a [u8]) -> Option<(&'a [u8], &'a [u8])> {
    let dest_len = read_length(data, 1)?;
    if dest_len > MAX_CONNECTION_ID {
        return None;
    }
    let dcid = take(data, dest_len)?;
    let source_len = read_length(data, 1)?;
    if source_len > MAX_CONNECTION_ID {
        return None;
    }
    Some((dcid, take(data, source_len)?))
}

pub(super) fn read_varint(data: &mut &[u8]) -> Option<u64> {
    let first = *data.first()?;
    let encoded = take(data, 1 << (first >> 6))?;
    Some(
        encoded[1..]
            .iter()
            .fold(u64::from(first & 0x3f), |value, &byte| {
                (value << 8) | u64::from(byte)
            }),
    )
}
