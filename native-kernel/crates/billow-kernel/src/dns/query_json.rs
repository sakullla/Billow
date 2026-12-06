use std::time::{SystemTime, UNIX_EPOCH};

use base64::prelude::{Engine as _, BASE64_STANDARD};
use serde_json::{json, Value};

use super::{
    caa_fields, cache, dns_strings, read_wire_name, wire_name_text, Record, RrData, CLASS_IN,
    FLAG_AD, FLAG_CD, FLAG_RA, FLAG_RD, TYPE_A,
};

// Canonical query mnemonics from the bundled Mihomo's miekg/dns v1.1.63.
const RR_TYPES: &[(u16, &str)] = &[
    (0, "None"),
    (1, "A"),
    (2, "NS"),
    (3, "MD"),
    (4, "MF"),
    (5, "CNAME"),
    (6, "SOA"),
    (7, "MB"),
    (8, "MG"),
    (9, "MR"),
    (10, "NULL"),
    (12, "PTR"),
    (13, "HINFO"),
    (14, "MINFO"),
    (15, "MX"),
    (16, "TXT"),
    (17, "RP"),
    (18, "AFSDB"),
    (19, "X25"),
    (20, "ISDN"),
    (21, "RT"),
    (23, "NSAP-PTR"),
    (24, "SIG"),
    (25, "KEY"),
    (26, "PX"),
    (27, "GPOS"),
    (28, "AAAA"),
    (29, "LOC"),
    (30, "NXT"),
    (31, "EID"),
    (32, "NIMLOC"),
    (33, "SRV"),
    (34, "ATMA"),
    (35, "NAPTR"),
    (36, "KX"),
    (37, "CERT"),
    (39, "DNAME"),
    (41, "OPT"),
    (42, "APL"),
    (43, "DS"),
    (44, "SSHFP"),
    (45, "IPSECKEY"),
    (46, "RRSIG"),
    (47, "NSEC"),
    (48, "DNSKEY"),
    (49, "DHCID"),
    (50, "NSEC3"),
    (51, "NSEC3PARAM"),
    (52, "TLSA"),
    (53, "SMIMEA"),
    (55, "HIP"),
    (56, "NINFO"),
    (57, "RKEY"),
    (58, "TALINK"),
    (59, "CDS"),
    (60, "CDNSKEY"),
    (61, "OPENPGPKEY"),
    (62, "CSYNC"),
    (63, "ZONEMD"),
    (64, "SVCB"),
    (65, "HTTPS"),
    (99, "SPF"),
    (100, "UINFO"),
    (101, "UID"),
    (102, "GID"),
    (103, "UNSPEC"),
    (104, "NID"),
    (105, "L32"),
    (106, "L64"),
    (107, "LP"),
    (108, "EUI48"),
    (109, "EUI64"),
    (128, "NXNAME"),
    (249, "TKEY"),
    (250, "TSIG"),
    (251, "IXFR"),
    (252, "AXFR"),
    (253, "MAILB"),
    (254, "MAILA"),
    (255, "ANY"),
    (256, "URI"),
    (257, "CAA"),
    (258, "AVC"),
    (260, "AMTRELAY"),
    (32768, "TA"),
    (32769, "DLV"),
    (65535, "Reserved"),
];

pub(crate) fn query_type(name: &str) -> Option<u16> {
    if name.is_empty() {
        return Some(TYPE_A);
    }
    RR_TYPES
        .iter()
        .find_map(|&(code, mnemonic)| (mnemonic == name).then_some(code))
}

fn type_name(code: u16) -> std::borrow::Cow<'static, str> {
    match RR_TYPES.binary_search_by_key(&code, |&(value, _)| value) {
        Ok(index) => RR_TYPES[index].1.into(),
        Err(_) => format!("TYPE{code}").into(),
    }
}

pub(super) fn answer(answer: &cache::Answer, name: &str, qtype: u16) -> Value {
    let message = &answer.message;
    let mut result = json!({
        "Status": message.rcode,
        "Question": [{"Name": qualified(name), "Qtype": qtype, "Qclass": CLASS_IN}],
        "TC": message.truncated(),
        "RD": message.flags & FLAG_RD != 0,
        "RA": message.flags & FLAG_RA != 0,
        "AD": message.flags & FLAG_AD != 0,
        "CD": message.flags & FLAG_CD != 0,
    });
    for (section, records) in [
        ("Answer", &message.answers),
        ("Authority", &message.authority),
        ("Additional", &message.additional),
    ] {
        if !records.is_empty() {
            let elapsed = answer.ttl.section_elapsed(records);
            result[section] = Value::Array(
                records
                    .iter()
                    .map(|record| record_json(record, elapsed))
                    .collect(),
            );
        }
    }
    result
}

fn qualified(name: &str) -> String {
    format!("{}.", name.trim_end_matches('.'))
}

fn record_json(record: &Record, elapsed: Option<u32>) -> Value {
    let data = match &record.data {
        RrData::A(ip) => ip.to_string(),
        RrData::Aaaa(ip) => ip.to_string(),
        RrData::Cname(host) => qualified(host),
        RrData::Presentation(data) => data.text.clone(),
        RrData::Other(wire) => presentation(record.rtype, wire)
            .unwrap_or_else(|| format!("\\# {} {}", wire.len(), hex::encode(wire))),
    };
    let ttl = cache::effective_ttl(record.ttl, elapsed);
    json!({"name": qualified(&record.name), "type": record.rtype, "TTL": ttl, "data": data})
}

fn quote(octets: &[u8]) -> String {
    use std::fmt::Write;
    let mut text = String::with_capacity(octets.len() + 2);
    text.push('"');
    for &byte in octets {
        match byte {
            b'"' | b'\\' => {
                text.push('\\');
                text.push(char::from(byte));
            }
            b' '..=b'~' => text.push(char::from(byte)),
            _ => write!(text, "\\{byte:03}").expect("writing to a string cannot fail"),
        }
    }
    text.push('"');
    text
}

fn presentation(rtype: u16, wire: &[u8]) -> Option<String> {
    let text = match (rtype, wire) {
        (16 | 99, _) => dns_strings(wire)
            .map(|chunk| chunk.map(quote))
            .collect::<Result<Vec<_>, _>>()
            .ok()?
            .join(" "),
        (25 | 48 | 57 | 60, [high, low, protocol, algorithm, key @ ..]) => {
            let flags = u16::from_be_bytes([*high, *low]);
            format!(
                "{flags} {protocol} {algorithm} {}",
                BASE64_STANDARD.encode(key)
            )
        }
        (43 | 59 | 32768..=32769, [high, low, algorithm, digest_type, digest @ ..]) => {
            let tag = u16::from_be_bytes([*high, *low]);
            format!(
                "{tag} {algorithm} {digest_type} {}",
                hex::encode_upper(digest)
            )
        }
        (44, [algorithm, digest_type, digest @ ..]) => {
            format!("{algorithm} {digest_type} {}", hex::encode_upper(digest))
        }
        (46, _) => signature(wire)?,
        (47, _) => nsec(wire)?,
        (52, [usage, selector, matching, association @ ..]) => {
            format!("{usage} {selector} {matching} {}", hex::encode(association))
        }
        (63, [a, b, c, d, scheme, algorithm, digest @ ..]) => {
            let serial = u32::from_be_bytes([*a, *b, *c, *d]);
            format!("{serial} {scheme} {algorithm} {}", hex::encode(digest))
        }
        (256, [a, b, c, d, target @ ..]) => {
            let priority = u16::from_be_bytes([*a, *b]);
            let weight = u16::from_be_bytes([*c, *d]);
            format!("{priority} {weight} {}", quote(target))
        }
        (257, _) => {
            let (flags, tag, value) = caa_fields(wire)?;
            format!("{flags} {} {}", String::from_utf8_lossy(tag), quote(value))
        }
        _ => return None,
    };
    Some(text)
}

fn signature(wire: &[u8]) -> Option<String> {
    let covered = type_name(u16::from_be_bytes(wire.get(..2)?.try_into().ok()?));
    let algorithm = *wire.get(2)?;
    let labels = *wire.get(3)?;
    let ttl = u32::from_be_bytes(wire.get(4..8)?.try_into().ok()?);
    let expiration = u32::from_be_bytes(wire.get(8..12)?.try_into().ok()?);
    let inception = u32::from_be_bytes(wire.get(12..16)?.try_into().ok()?);
    let key_tag = u16::from_be_bytes(wire.get(16..18)?.try_into().ok()?);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let mut offset = 18;
    let mut scratch = [0; 255];
    let signer = wire_name_text(read_wire_name(wire, &mut offset, &mut scratch).ok()?);
    let signature = BASE64_STANDARD.encode(wire.get(offset..)?);
    let expiration = signature_time(expiration, now);
    let inception = signature_time(inception, now);
    Some(format!("{covered} {algorithm} {labels} {ttl} {expiration} {inception} {key_tag} {signer} {signature}"))
}

fn signature_time(serial: u32, now: i64) -> String {
    // Use the bundled resolver's DNSSEC serial arithmetic before formatting UTC.
    let half_range = 1i64 << 31;
    let serial = i64::from(serial);
    let offset = ((serial - now) / half_range - 1).max(0);
    let seconds = serial - offset * half_range;
    let (year, month, day) = crate::calendar::civil_from_days(seconds.div_euclid(86_400));
    let seconds_of_day = seconds.rem_euclid(86_400);
    let hour = seconds_of_day / 3600;
    let minute = seconds_of_day / 60 % 60;
    let second = seconds_of_day % 60;
    format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}")
}

fn nsec(wire: &[u8]) -> Option<String> {
    use std::fmt::Write;
    let mut offset = 0;
    let mut scratch = [0; 255];
    let mut text = wire_name_text(read_wire_name(wire, &mut offset, &mut scratch).ok()?);
    let mut bitmap = wire.get(offset..)?;
    while let [window, length, body @ ..] = bitmap {
        let length = usize::from(*length);
        if !(1..=32).contains(&length) {
            return None;
        }
        let (bits, remaining) = body.split_at_checked(length)?;
        for (index, &byte) in bits.iter().enumerate() {
            for bit in 0..8 {
                if byte & (0x80 >> bit) != 0 {
                    let code = u16::from(*window) * 256 + (index * 8 + bit) as u16;
                    write!(text, " {}", type_name(code)).expect("writing to a string cannot fail");
                }
            }
        }
        bitmap = remaining;
    }
    bitmap.is_empty().then_some(text)
}
