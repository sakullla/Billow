//! Inspect client QUIC Initial packets without consuming the UDP payload.

use std::ops::Range;

use aes_gcm::{aead::AeadInPlace, Aes128Gcm, KeyInit, Nonce, Tag};
use hkdf::Hkdf;
use ring::aead::quic;
use sha2::Sha256;

use super::{client_hello_host, read_length, take};

const MAX_CRYPTO_BYTES: usize = 64 * 1024;
const MAX_DATAGRAM_BYTES: usize = u16::MAX as usize;
const MAX_INSPECTED_BYTES: usize = 256 * 1024;
const MAX_PACKETS: usize = 128;
const MAX_CONNECTION_ID: usize = 20;
const PACKET_NUMBER_LIMIT: u64 = 1 << 62;
const HEADER_SAMPLE_LEN: usize = 16;
const TAG_LEN: usize = 16;

struct Version {
    initial_type: u8,
    retry_type: u8,
    salt: [u8; 20],
    labels: [&'static [u8]; 3],
}

const V1_LABELS: [&[u8]; 3] = [b"quic key", b"quic iv", b"quic hp"];
const DRAFT_29: Version = Version {
    initial_type: 0x00,
    retry_type: 0x30,
    salt: [
        0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11,
        0xe0, 0x43, 0x90, 0xa8, 0x99,
    ],
    labels: V1_LABELS,
};
const V1: Version = Version {
    initial_type: 0x00,
    retry_type: 0x30,
    salt: [
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
        0xad, 0xcc, 0xbb, 0x7f, 0x0a,
    ],
    labels: V1_LABELS,
};
const V2: Version = Version {
    initial_type: 0x10,
    retry_type: 0x00,
    salt: [
        0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d,
        0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
    ],
    labels: [b"quicv2 key", b"quicv2 iv", b"quicv2 hp"],
};

fn version_parameters(version: u32) -> Option<&'static Version> {
    match version {
        0xff00_001d => Some(&DRAFT_29),
        0x0000_0001 => Some(&V1),
        0x6b33_43cf => Some(&V2),
        _ => None,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum InitialInspection {
    Pending,
    Host(String),
    Stop,
}

/// Per-flow decoder. Retain it across datagrams only while the outcome is `Pending`.
/// The UDP caller owns the elapsed-time limit and packet buffering for forwarding.
pub(crate) struct InitialSniffer {
    bytes_left: usize,
    packets_left: usize,
    version: Option<u32>,
    keys: [Option<Box<InitialKeys>>; 2],
    crypto: CryptoStream,
}

impl Default for InitialSniffer {
    fn default() -> Self {
        Self {
            bytes_left: MAX_INSPECTED_BYTES,
            packets_left: MAX_PACKETS,
            version: None,
            keys: [None, None],
            crypto: CryptoStream::default(),
        }
    }
}

impl InitialSniffer {
    pub(crate) fn inspect(&mut self, datagram: &[u8]) -> InitialInspection {
        if datagram.is_empty()
            || datagram.len() > MAX_DATAGRAM_BYTES
            || self.read_datagram(datagram).is_none()
        {
            return InitialInspection::Stop;
        }

        match self.crypto.inspect() {
            InitialInspection::Pending if self.bytes_left == 0 || self.packets_left == 0 => {
                InitialInspection::Stop
            }
            result => result,
        }
    }

    fn read_datagram(&mut self, mut wire: &[u8]) -> Option<()> {
        self.bytes_left = self.bytes_left.checked_sub(wire.len())?;
        let mut scratch = Vec::new();
        let mut first = true;
        while let Some(&flags) = wire.first() {
            self.packets_left = self.packets_left.checked_sub(1)?;
            if !first && flags & 0x80 == 0 {
                break; // A coalesced short header consumes the datagram tail.
            }
            let packet = LongHeader::parse(wire)?;
            if self
                .version
                .is_some_and(|version| version != packet.version)
            {
                return None;
            }
            if packet.initial {
                let bytes = &wire[..packet.end];
                if let Some(plaintext) = self.open_initial(&packet, bytes, &mut scratch) {
                    self.version = Some(packet.version);
                    self.crypto.read_frames(&scratch[plaintext])?;
                }
            }
            wire = &wire[packet.end..];
            first = false;
        }
        Some(())
    }

    fn open_initial(
        &mut self,
        header: &LongHeader<'_>,
        wire: &[u8],
        scratch: &mut Vec<u8>,
    ) -> Option<Range<usize>> {
        let mut largest = None;
        let mut known_dcid = false;
        for key in self.keys.iter_mut().flatten() {
            if let Some(plaintext) = key.open(wire, header.number_start, scratch) {
                return Some(plaintext);
            }
            largest = largest.max(key.largest);
            known_dcid |= key.dcid == header.dcid;
        }
        if known_dcid {
            return None;
        }

        // A Retry can change the Initial keys while preserving packet numbering.
        // Keep the original and latest authenticated epochs for delayed packets.
        let mut key = InitialKeys::new(header.parameters, header.dcid, largest);
        let plaintext = key.open(wire, header.number_start, scratch)?;
        let slot = usize::from(self.keys[0].is_some());
        self.keys[slot] = Some(Box::new(key));
        Some(plaintext)
    }
}

struct LongHeader<'a> {
    version: u32,
    parameters: &'static Version,
    dcid: &'a [u8],
    initial: bool,
    number_start: usize,
    end: usize,
}

impl<'a> LongHeader<'a> {
    fn parse(wire: &'a [u8]) -> Option<Self> {
        let mut data = wire;
        let flags = take(&mut data, 1)?[0];
        if flags & 0xc0 != 0xc0 {
            return None;
        }
        let version = u32::from_be_bytes(take(&mut data, 4)?.try_into().ok()?);
        let parameters = version_parameters(version)?;
        let dcid_len = read_length(&mut data, 1)?;
        if !(1..=MAX_CONNECTION_ID).contains(&dcid_len) {
            return None;
        }
        let dcid = take(&mut data, dcid_len)?;
        let scid_len = read_length(&mut data, 1)?;
        if scid_len > MAX_CONNECTION_ID {
            return None;
        }
        take(&mut data, scid_len)?;

        let packet_type = flags & 0x30;
        let initial = packet_type == parameters.initial_type;
        if initial {
            let token_len = usize::try_from(read_varint(&mut data)?).ok()?;
            take(&mut data, token_len)?;
        }
        let length = if packet_type == parameters.retry_type {
            data.len() // Retry has no Length field.
        } else {
            usize::try_from(read_varint(&mut data)?).ok()?
        };
        let number_start = wire.len() - data.len();
        if length > data.len() || (initial && length < 4 + HEADER_SAMPLE_LEN) {
            return None;
        }
        Some(Self {
            version,
            parameters,
            dcid,
            initial,
            number_start,
            end: number_start + length,
        })
    }
}

struct InitialKeys {
    dcid: Vec<u8>,
    largest: Option<u64>,
    cipher: Aes128Gcm,
    header: quic::HeaderProtectionKey,
    iv: [u8; 12],
}

impl InitialKeys {
    fn new(version: &Version, dcid: &[u8], largest: Option<u64>) -> Self {
        let initial = Hkdf::<Sha256>::new(Some(&version.salt), dcid);
        let client_secret = expand_label::<32>(&initial, b"client in");
        let secret = Hkdf::<Sha256>::from_prk(&client_secret).expect("SHA-256 PRK length");
        let [key_label, iv_label, header_label] = version.labels;
        let key = expand_label::<16>(&secret, key_label);
        let header_key = expand_label::<16>(&secret, header_label);
        Self {
            dcid: dcid.to_vec(),
            largest,
            cipher: Aes128Gcm::new_from_slice(&key).expect("AES-128 key"),
            header: quic::HeaderProtectionKey::new(&quic::AES_128, &header_key)
                .expect("AES-128 header key"),
            iv: expand_label(&secret, iv_label),
        }
    }

    fn open(
        &mut self,
        wire: &[u8],
        number_start: usize,
        scratch: &mut Vec<u8>,
    ) -> Option<Range<usize>> {
        let sample = wire.get(number_start + 4..number_start + 4 + HEADER_SAMPLE_LEN)?;
        let mask = self.header.new_mask(sample).ok()?;
        let flags = wire[0] ^ (mask[0] & 0x0f);
        if flags & 0x0c != 0 {
            return None;
        }
        let number_len = usize::from(flags & 0x03) + 1;
        let header_len = number_start + number_len;

        scratch.clear();
        scratch.extend_from_slice(wire);
        let (header, ciphertext) = scratch.split_at_mut(header_len);
        header[0] = flags;
        for (byte, mask) in header[number_start..].iter_mut().zip(&mask[1..]) {
            *byte ^= mask;
        }
        let truncated = header[number_start..]
            .iter()
            .fold(0, |value, &byte| (value << 8) | u64::from(byte));
        let number = decode_packet_number(number_len, self.largest, truncated)?;
        let mut nonce = self.iv;
        for (byte, number_byte) in nonce[4..].iter_mut().zip(number.to_be_bytes()) {
            *byte ^= number_byte;
        }

        let plaintext_len = ciphertext.len().checked_sub(TAG_LEN)?;
        let (plaintext, tag) = ciphertext.split_at_mut(plaintext_len);
        self.cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&nonce),
                header,
                plaintext,
                Tag::from_slice(tag),
            )
            .ok()?;
        self.largest = self.largest.max(Some(number));
        Some(header_len..header_len + plaintext_len)
    }
}

fn expand_label<const N: usize>(key: &Hkdf<Sha256>, label: &[u8]) -> [u8; N] {
    let prefix = b"tls13 ";
    let mut out = [0; N];
    key.expand_multi_info(
        &[
            &(N as u16).to_be_bytes(),
            &[(prefix.len() + label.len()) as u8],
            prefix,
            label,
            &[0],
        ],
        &mut out,
    )
    .expect("QUIC HKDF label length");
    out
}

fn decode_packet_number(length: usize, largest: Option<u64>, truncated: u64) -> Option<u64> {
    // RFC 9000 Appendix A.3, using the next expected number as window center.
    let expected = largest.map_or(0, |number| number + 1);
    let window = 1 << (length * 8);
    let half = window / 2;
    let mut candidate = (expected & !(window - 1)) | truncated;
    if candidate + half <= expected && candidate < PACKET_NUMBER_LIMIT - window {
        candidate += window;
    } else if candidate > expected + half && candidate >= window {
        candidate -= window;
    }
    (candidate < PACKET_NUMBER_LIMIT).then_some(candidate)
}

fn read_varint(data: &mut &[u8]) -> Option<u64> {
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

#[derive(Default)]
struct CryptoStream {
    data: Vec<u8>,
    received: Vec<u64>,
    contiguous: usize,
}

impl CryptoStream {
    fn read_frames(&mut self, mut data: &[u8]) -> Option<()> {
        while let Some((&kind, rest)) = data.split_first() {
            data = rest;
            match kind {
                0x00 | 0x01 => {} // PADDING / PING
                0x02 | 0x03 => {
                    // ACK / ACK_ECN
                    read_varint(&mut data)?; // Largest Acknowledged
                    read_varint(&mut data)?; // ACK Delay
                    let ranges = read_varint(&mut data)?;
                    read_varint(&mut data)?; // First ACK Range
                    if ranges > (data.len() / 2) as u64 {
                        return None;
                    }
                    for _ in 0..ranges {
                        read_varint(&mut data)?; // Gap
                        read_varint(&mut data)?; // ACK Range Length
                    }
                    if kind == 0x03 {
                        for _ in 0..3 {
                            read_varint(&mut data)?; // ECN counts
                        }
                    }
                }
                0x06 => {
                    // CRYPTO
                    let offset = usize::try_from(read_varint(&mut data)?).ok()?;
                    let length = usize::try_from(read_varint(&mut data)?).ok()?;
                    self.add_fragment(offset, take(&mut data, length)?)?;
                }
                0x1c => {
                    // CONNECTION_CLOSE (transport)
                    read_varint(&mut data)?; // Error Code
                    read_varint(&mut data)?; // Frame Type
                    let length = usize::try_from(read_varint(&mut data)?).ok()?;
                    take(&mut data, length)?;
                }
                _ => return None,
            }
        }
        Some(())
    }

    fn add_fragment(&mut self, offset: usize, fragment: &[u8]) -> Option<()> {
        if fragment.is_empty() {
            return Some(());
        }
        let end = offset.checked_add(fragment.len())?;
        if end > MAX_CRYPTO_BYTES {
            return None;
        }
        if end > self.data.len() {
            let capacity = end.next_power_of_two();
            if capacity > self.data.capacity() {
                self.data.reserve_exact(capacity - self.data.len());
            }
            let words = capacity.div_ceil(64);
            if words > self.received.capacity() {
                self.received.reserve_exact(words - self.received.len());
            }
            self.data.resize(end, 0);
            self.received.resize(end.div_ceil(64), 0);
        }
        for (index, &byte) in (offset..end).zip(fragment) {
            let word = &mut self.received[index / 64];
            let bit = 1 << (index % 64);
            if *word & bit != 0 && self.data[index] != byte {
                return None; // CRYPTO retransmissions must not change stream bytes.
            }
            self.data[index] = byte;
            *word |= bit;
        }
        while self.contiguous < self.data.len()
            && self.received[self.contiguous / 64] & (1 << (self.contiguous % 64)) != 0
        {
            self.contiguous += 1;
        }
        Some(())
    }

    fn inspect(&self) -> InitialInspection {
        let mut data = &self.data[..self.contiguous];
        let Some(&kind) = data.first() else {
            return InitialInspection::Pending;
        };
        if kind != 1 {
            return InitialInspection::Stop;
        }
        data = &data[1..];
        let Some(length) = read_length(&mut data, 3) else {
            return InitialInspection::Pending;
        };
        if length > MAX_CRYPTO_BYTES - 4 {
            return InitialInspection::Stop;
        }
        let Some(body) = take(&mut data, length) else {
            return InitialInspection::Pending;
        };
        client_hello_host(body).map_or(InitialInspection::Stop, InitialInspection::Host)
    }
}

#[cfg(test)]
mod tests;
