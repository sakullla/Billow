//! Cleartext QUIC long headers shared by transparent sniffing and UDP flow correlation.
use super::{read_length, take};

const MAX_CONNECTION_ID: usize = 20;

pub(crate) struct LongHeader<'a> {
    pub version: u32,
    pub scid: &'a [u8],
    pub dcid: &'a [u8],
    pub initial: bool,
    pub retry: bool,
    pub handshake: bool,
    pub number_start: usize,
    pub end: usize,
}

impl<'a> LongHeader<'a> {
    #[cfg(any(feature = "device-vpn", test))]
    pub fn parse(wire: &'a [u8]) -> Option<Self> {
        Self::parse_header(wire, true)
    }

    /// A peer can use RFC 9287 from a prior connection, including in its
    /// first resumed Initial. Passive observers still check IDs and version.
    pub fn parse_observed(wire: &'a [u8]) -> Option<Self> {
        Self::parse_header(wire, false)
    }

    /// Retry integrity covers both the cleartext packet and the original
    /// destination CID (RFC 9001 §5.8, RFC 9369 §3.3.3). No TLS keys or
    /// application decryption are involved.
    pub fn valid_retry(&self, wire: &[u8], original: &[u8]) -> bool {
        use aes_gcm::{aead::AeadInPlace, Aes128Gcm, KeyInit, Nonce, Tag};
        if !self.retry
            || wire.len().saturating_sub(self.number_start) <= 16
            || self.scid == original
        {
            return false;
        }
        let (key, nonce): (u128, [u8; 12]) = match self.version {
            1 => (
                0xbe0c690b9f66575a1d766b54e368c84e,
                [
                    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
                ],
            ),
            0x6b33_43cf => (
                0x8fb4b01b56ac48e260fbcbcead7ccc92,
                [
                    0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a,
                ],
            ),
            0xff00_001d => (
                0xccce187ed09a09d05728155a6cb96be1,
                [
                    0xe5, 0x49, 0x30, 0xf9, 0x7f, 0x21, 0x36, 0xf0, 0x53, 0x0a, 0x8c, 0x1c,
                ],
            ),
            _ => return false,
        };
        let (header_token, tag) = wire.split_at(wire.len() - 16);
        let mut authenticated = Vec::with_capacity(1 + original.len() + header_token.len());
        authenticated.push(original.len() as u8);
        authenticated.extend_from_slice(original);
        authenticated.extend_from_slice(header_token);
        Aes128Gcm::new(&key.to_be_bytes().into())
            .decrypt_in_place_detached(
                Nonce::from_slice(&nonce),
                &authenticated,
                &mut [],
                Tag::from_slice(tag),
            )
            .is_ok()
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
        if require_fixed_bit && dcid.is_empty() {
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
            retry: packet_type == retry_type,
            handshake: packet_type == initial_type + 0x20,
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
