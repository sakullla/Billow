//! RFC 1350 transfer IDs and RFC 2347 option negotiation. The caller checks
//! the association, remote host and flow lifetime before assigning a new port.
#[derive(Clone, Debug)]
pub(crate) struct TftpRequest {
    write: bool,
    options: Vec<(Vec<u8>, Vec<u8>)>,
}

impl TftpRequest {
    pub(crate) fn parse(packet: &[u8]) -> Option<Self> {
        if packet.len() > 512 {
            return None;
        }
        let (write, mut fields) = match packet {
            [0, 1, rest @ ..] => (false, rest),
            [0, 2, rest @ ..] => (true, rest),
            _ => return None,
        };
        field(&mut fields)?; // The file name is not retained.
        let mode = field(&mut fields)?;
        if ![b"netascii".as_slice(), b"octet", b"mail"]
            .iter()
            .any(|m| mode.eq_ignore_ascii_case(m))
        {
            return None;
        }
        let mut options: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        while !fields.is_empty() {
            let (name, value) = option(&mut fields)?;
            if options
                .iter()
                .any(|(key, _)| key.eq_ignore_ascii_case(name))
            {
                return None;
            }
            options.push((name.to_ascii_lowercase(), value.to_vec()));
        }
        Some(Self { write, options })
    }

    pub(crate) fn accepts_first_reply(&self, packet: &[u8]) -> bool {
        match packet {
            // With no OACK, both parties use the default 512-byte block size.
            [0, 3, 0, 1, data @ ..] => !self.write && data.len() <= 512,
            [0, 4, 0, 0] => self.write,
            [0, 6, rest @ ..] if !rest.is_empty() && !self.options.is_empty() => {
                let mut fields = rest;
                let mut seen = vec![false; self.options.len()];
                while !fields.is_empty() {
                    let Some((name, value)) = option(&mut fields) else {
                        return false;
                    };
                    let Some(index) = self
                        .options
                        .iter()
                        .position(|(key, _)| key.eq_ignore_ascii_case(name))
                    else {
                        return false;
                    };
                    let (key, offered) = &self.options[index];
                    if std::mem::replace(&mut seen[index], true)
                        || !acknowledges(key, offered, value, self.write)
                    {
                        return false;
                    }
                }
                true
            }
            _ => false,
        }
    }

    pub(crate) fn accepts_client_packet(&self, packet: &[u8]) -> bool {
        self.transfer_packet(packet, self.write)
    }

    pub(crate) fn accepts_server_packet(&self, packet: &[u8]) -> bool {
        if packet.starts_with(&[0, 6]) {
            return self.accepts_first_reply(packet);
        }
        self.transfer_packet(packet, !self.write)
    }

    fn transfer_packet(&self, packet: &[u8], sends_data: bool) -> bool {
        match packet {
            [0, 4, _, _] => !sends_data,
            [0, 3, _, _, data @ ..] => sends_data && data.len() <= 65464,
            [0, 5, _, _, message @ ..] => message
                .strip_suffix(&[0])
                .is_some_and(|message| !message.contains(&0)),
            _ => false,
        }
    }
}

fn field<'a>(remaining: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = remaining.iter().position(|byte| *byte == 0)?;
    let (value, rest) = remaining.split_at(len);
    *remaining = &rest[1..];
    (!value.is_empty()).then_some(value)
}

fn option<'a>(fields: &mut &'a [u8]) -> Option<(&'a [u8], &'a [u8])> {
    let name = field(fields)?;
    let value = field(fields)?;
    (name.iter().all(u8::is_ascii_graphic) && value.iter().all(|c| matches!(c, b' '..=b'~')))
        .then_some((name, value))
}

fn acknowledges(name: &[u8], offered: &[u8], reply: &[u8], write: bool) -> bool {
    let decimal = |s: &[u8]| {
        if !s.iter().all(u8::is_ascii_digit) {
            return None;
        }
        std::str::from_utf8(s).ok()?.parse::<u64>().ok()
    };
    if !matches!(name, b"blksize" | b"windowsize" | b"timeout" | b"tsize") {
        return true;
    }
    let (Some(max), Some(value)) = (decimal(offered), decimal(reply)) else {
        return false;
    };
    match name {
        b"blksize" => (8..=65464).contains(&max) && (8..=max).contains(&value),
        b"windowsize" => (1..=65535).contains(&max) && (1..=max).contains(&value),
        b"timeout" => (1..=255).contains(&max) && value == max,
        b"tsize" => {
            if write {
                value == max
            } else {
                max == 0
            }
        }
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smart_tftp_correlates_direction_block_and_negotiated_options() {
        let rrq =
            TftpRequest::parse(b"\x00\x01image\0OcTeT\0blksize\x001024\0timeout\x003\0").unwrap();
        let wrq = TftpRequest::parse(b"\x00\x02image\0netascii\0").unwrap();
        assert!(rrq.accepts_first_reply(b"\0\x03\0\x01data"));
        assert!(wrq.accepts_first_reply(b"\0\x04\0\0"));
        assert!(rrq.accepts_server_packet(b"\0\x03\0\x02data"));
        assert!(!wrq.accepts_server_packet(b"\0\x03\0\x02data"));
        assert!(rrq.accepts_first_reply(b"\0\x06BLKSIZE\x00512\0"));
        for wrong in [
            &b"\0\x04\0\0"[..],
            b"\0\x03\0\x02",
            b"\0\x06other\x001\0",
            b"\0\x06blksize\x002048\0",
            b"\0\x06timeout\x002\0",
            b"\0\x06timeout\x003\0TIMEOUT\x003\0",
        ] {
            assert!(!rrq.accepts_first_reply(wrong));
        }
        assert!(rrq.accepts_client_packet(b"\0\x04\0\x01"));
        assert!(!wrq.accepts_client_packet(b"\0\x04\0\x01"));
        assert!(wrq.accepts_client_packet(b"\0\x03\0\x01data"));
        assert!(wrq.accepts_client_packet(b"\0\x05\0\x01error\0"));
        assert!(!rrq.accepts_client_packet(b"\0\x05\0\x01error"));
        assert!(TftpRequest::parse(b"\x00\x01short\0octet").is_none());
        assert!(TftpRequest::parse(b"\x00\x01short\0bad\0").is_none());
        assert!(TftpRequest::parse(b"\x00\x01short\0octet\0opt\0one\0opt\0two\0").is_none());
    }
}
