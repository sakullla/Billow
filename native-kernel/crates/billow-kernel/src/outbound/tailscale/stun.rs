//! Minimal RFC 5389 STUN Binding client for discovering this node's mapped
//! public UDP endpoint over the shared Tailscale UDP socket.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS_RESPONSE: u16 = 0x0101;
const MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];
const MAGIC_COOKIE_U16: u16 = 0x2112;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// Build a 20-byte RFC 5389 STUN Binding Request.
pub(super) fn build_binding_request(txid: &[u8; 12]) -> [u8; 20] {
    let mut packet = [0u8; 20];
    packet[0..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    packet[2..4].copy_from_slice(&0u16.to_be_bytes());
    packet[4..8].copy_from_slice(&MAGIC_COOKIE);
    packet[8..20].copy_from_slice(txid);
    packet
}

/// Returns true if `packet` carries the RFC 5389 STUN header & magic cookie.
pub(super) fn is_stun_packet(packet: &[u8]) -> bool {
    packet.len() >= 20 && (packet[0] & 0xC0) == 0 && packet[4..8] == MAGIC_COOKIE
}

/// Extract the 96-bit transaction ID from a STUN message.
pub(super) fn txid(packet: &[u8]) -> Option<[u8; 12]> {
    if !is_stun_packet(packet) {
        return None;
    }
    packet[8..20].try_into().ok()
}

/// Parse a STUN Binding Success Response and verify `expected_txid`.
/// Prefers `XOR-MAPPED-ADDRESS` (0x0020) and falls back to `MAPPED-ADDRESS` (0x0001).
pub(super) fn parse_binding_response(
    packet: &[u8],
    expected_txid: &[u8; 12],
) -> Option<SocketAddr> {
    if !is_stun_packet(packet) {
        return None;
    }
    let msg_type = u16::from_be_bytes([packet[0], packet[1]]);
    if msg_type != BINDING_SUCCESS_RESPONSE {
        return None;
    }
    let msg_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if msg_len % 4 != 0 || 20 + msg_len > packet.len() {
        return None;
    }
    if &packet[8..20] != expected_txid {
        return None;
    }

    let mut cursor = 20;
    let end = 20 + msg_len;
    let mut fallback: Option<SocketAddr> = None;

    while cursor + 4 <= end {
        let attr_type = u16::from_be_bytes([packet[cursor], packet[cursor + 1]]);
        let attr_len = u16::from_be_bytes([packet[cursor + 2], packet[cursor + 3]]) as usize;
        cursor += 4;
        if cursor + attr_len > end {
            return None;
        }
        let value = &packet[cursor..cursor + attr_len];
        match attr_type {
            ATTR_XOR_MAPPED_ADDRESS => {
                if let Some(addr) = parse_address(value, true, expected_txid) {
                    return Some(addr);
                }
            }
            ATTR_MAPPED_ADDRESS => {
                if fallback.is_none() {
                    fallback = parse_address(value, false, expected_txid);
                }
            }
            _ => {}
        }
        let padded = (attr_len + 3) & !3;
        cursor = cursor.saturating_add(padded);
    }
    fallback
}

fn parse_address(value: &[u8], xor: bool, txid: &[u8; 12]) -> Option<SocketAddr> {
    if value.len() < 4 {
        return None;
    }
    let family = value[1];
    let raw_port = u16::from_be_bytes([value[2], value[3]]);
    let port = if xor {
        raw_port ^ MAGIC_COOKIE_U16
    } else {
        raw_port
    };
    if port == 0 {
        return None;
    }
    let ip = match family {
        0x01 => {
            if value.len() < 8 {
                return None;
            }
            let mut octets = [value[4], value[5], value[6], value[7]];
            if xor {
                for i in 0..4 {
                    octets[i] ^= MAGIC_COOKIE[i];
                }
            }
            IpAddr::V4(Ipv4Addr::from(octets))
        }
        0x02 => {
            if value.len() < 20 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&value[4..20]);
            if xor {
                for i in 0..4 {
                    octets[i] ^= MAGIC_COOKIE[i];
                }
                for i in 0..12 {
                    octets[4 + i] ^= txid[i];
                }
            }
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        _ => return None,
    };
    if ip.is_unspecified() || ip.is_multicast() {
        return None;
    }
    Some(SocketAddr::new(ip, port))
}

#[cfg(test)]
fn build_binding_response(txid: &[u8; 12], mapped: SocketAddr, use_xor: bool) -> Vec<u8> {
    let mut attr = Vec::new();
    let attr_type = if use_xor {
        ATTR_XOR_MAPPED_ADDRESS
    } else {
        ATTR_MAPPED_ADDRESS
    };
    let port = if use_xor {
        mapped.port() ^ MAGIC_COOKIE_U16
    } else {
        mapped.port()
    };
    match mapped.ip() {
        IpAddr::V4(v4) => {
            attr.extend_from_slice(&attr_type.to_be_bytes());
            attr.extend_from_slice(&8u16.to_be_bytes());
            attr.push(0);
            attr.push(0x01);
            attr.extend_from_slice(&port.to_be_bytes());
            let mut octets = v4.octets();
            if use_xor {
                for i in 0..4 {
                    octets[i] ^= MAGIC_COOKIE[i];
                }
            }
            attr.extend_from_slice(&octets);
        }
        IpAddr::V6(v6) => {
            attr.extend_from_slice(&attr_type.to_be_bytes());
            attr.extend_from_slice(&20u16.to_be_bytes());
            attr.push(0);
            attr.push(0x02);
            attr.extend_from_slice(&port.to_be_bytes());
            let mut octets = v6.octets();
            if use_xor {
                for i in 0..4 {
                    octets[i] ^= MAGIC_COOKIE[i];
                }
                for i in 0..12 {
                    octets[4 + i] ^= txid[i];
                }
            }
            attr.extend_from_slice(&octets);
        }
    }
    let mut out = Vec::with_capacity(20 + attr.len());
    out.extend_from_slice(&BINDING_SUCCESS_RESPONSE.to_be_bytes());
    out.extend_from_slice(&(attr.len() as u16).to_be_bytes());
    out.extend_from_slice(&MAGIC_COOKIE);
    out.extend_from_slice(txid);
    out.extend_from_slice(&attr);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stun_binding_request_and_response_roundtrip_v4_and_v6() {
        let id = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let req = build_binding_request(&id);
        assert!(is_stun_packet(&req));
        assert_eq!(txid(&req), Some(id));
        assert_eq!(parse_binding_response(&req, &id), None);

        let v4: SocketAddr = "203.0.113.42:54321".parse().unwrap();
        let resp_xor = build_binding_response(&id, v4, true);
        assert_eq!(parse_binding_response(&resp_xor, &id), Some(v4));
        let resp_plain = build_binding_response(&id, v4, false);
        assert_eq!(parse_binding_response(&resp_plain, &id), Some(v4));

        let v6: SocketAddr = "[2001:db8::cafe]:41641".parse().unwrap();
        let resp_v6 = build_binding_response(&id, v6, true);
        assert_eq!(parse_binding_response(&resp_v6, &id), Some(v6));
    }

    #[test]
    fn stun_response_rejects_wrong_txid_bad_magic_and_invalid_addresses() {
        let id = [7u8; 12];
        let other = [8u8; 12];
        let valid: SocketAddr = "198.51.100.7:3478".parse().unwrap();
        let mut resp = build_binding_response(&id, valid, true);
        assert_eq!(parse_binding_response(&resp, &other), None);

        resp[4] ^= 0xff;
        assert!(!is_stun_packet(&resp));
        assert_eq!(parse_binding_response(&resp, &id), None);

        let zero_port: SocketAddr = "198.51.100.7:0".parse().unwrap();
        assert_eq!(
            parse_binding_response(&build_binding_response(&id, zero_port, true), &id),
            None
        );

        let unspec: SocketAddr = "0.0.0.0:1234".parse().unwrap();
        assert_eq!(
            parse_binding_response(&build_binding_response(&id, unspec, true), &id),
            None
        );
    }
}
