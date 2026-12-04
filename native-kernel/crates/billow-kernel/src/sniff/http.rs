mod hpack;

use super::{validated_host, Inspection};

const HTTP2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const METHODS: &[&[u8]] = &[
    b"GET", b"POST", b"HEAD", b"PUT", b"DELETE", b"OPTIONS", b"CONNECT", b"PATCH", b"TRACE",
];

#[derive(Default)]
pub(super) struct Inspector {
    http1: Http1,
    http2: Option<Box<Http2>>,
}

impl Inspector {
    pub(super) fn inspect(&mut self, data: &[u8]) -> Inspection {
        if data.starts_with(HTTP2_PREFACE) {
            return self
                .http2
                .get_or_insert_with(|| Box::new(Http2::new()))
                .inspect(data);
        }
        if HTTP2_PREFACE.starts_with(data) {
            return Inspection::NeedMore;
        }
        self.http1.inspect(data)
    }
}

#[derive(Default)]
struct Http1 {
    line_start: usize,
    scan_from: usize,
}

impl Http1 {
    fn inspect(&mut self, data: &[u8]) -> Inspection {
        if self.line_start == 0 {
            let Some(method_end) = data.iter().take(8).position(|byte| *byte == b' ') else {
                return if METHODS.iter().any(|method| {
                    method
                        .get(..data.len())
                        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(data))
                }) {
                    Inspection::NeedMore
                } else {
                    Inspection::NoHost
                };
            };
            if !METHODS
                .iter()
                .any(|method| method.eq_ignore_ascii_case(&data[..method_end]))
            {
                return Inspection::NoHost;
            }
            let Some(line) = self.next_line(data) else {
                return Inspection::NeedMore;
            };
            let mut request = line[method_end + 1..].splitn(2, |byte| *byte == b' ');
            let Some(target) = request.next().filter(|target| !target.is_empty()) else {
                return Inspection::NoHost;
            };
            if !request
                .next()
                .is_some_and(|protocol| protocol.starts_with(b"HTTP/1."))
            {
                return Inspection::NoHost;
            }
            if !matches!(target[0], b'/' | b'*') {
                if let Some(host) = target_authority(target) {
                    return Inspection::Host(host, false);
                }
            }
        }
        while let Some(line) = self.next_line(data) {
            if line.is_empty() {
                return Inspection::NoHost;
            }
            if line
                .get(..5)
                .is_some_and(|field| field.eq_ignore_ascii_case(b"host:"))
            {
                return host_field(&line[5..]);
            }
        }
        Inspection::NeedMore
    }

    fn next_line<'a>(&mut self, data: &'a [u8]) -> Option<&'a [u8]> {
        if let Some(relative) = data[self.scan_from..]
            .windows(2)
            .position(|window| window == b"\r\n")
        {
            let end = self.scan_from + relative;
            let line = &data[self.line_start..end];
            self.line_start = end + 2;
            self.scan_from = self.line_start;
            Some(line)
        } else {
            // The final CR can be followed by an LF in the next read.
            self.scan_from = self.line_start.max(data.len().saturating_sub(1));
            None
        }
    }
}

fn target_authority(target: &[u8]) -> Option<String> {
    let target = std::str::from_utf8(target).ok()?;
    let authority = target
        .split_once("://")
        .map_or(target, |(_, authority)| authority);
    let authority = authority.split(['/', '?', '#']).next()?;
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, authority)| authority);
    parse_host(authority)
}

fn parse_host(authority: &str) -> Option<String> {
    let authority = authority.trim();
    // An IP literal supplies no domain, with or without an explicit port.
    if authority.starts_with('[') {
        return None;
    }
    let host = match authority.split_once(':') {
        Some((host, port)) if !port.contains(':') => host,
        Some(_) => return None,
        None => authority,
    };
    validated_host(host)
}

fn host_field(bytes: &[u8]) -> Inspection {
    std::str::from_utf8(bytes)
        .ok()
        .and_then(parse_host)
        .map_or(Inspection::NoHost, |host| Inspection::Host(host, false))
}

const FRAME_HEADER: usize = 9;
const MAX_FRAME: usize = 16 * 1024;
const SETTINGS: u8 = 4;
const HEADERS: u8 = 1;
const CONTINUATION: u8 = 9;
const ACK: u8 = 1;
const END_HEADERS: u8 = 4;
const PADDED: u8 = 8;
const PRIORITY: u8 = 0x20;

struct Frame {
    end: usize,
    fragment: Option<Fragment>,
}

struct Fragment {
    offset: usize,
    end: usize,
    last: bool,
}

struct Http2 {
    offset: usize,
    frame: Option<Frame>,
    stream: Option<u32>,
    decoder: hpack::Decoder,
    block: Vec<u8>,
    decoded: usize,
}

impl Http2 {
    fn new() -> Self {
        Self {
            offset: HTTP2_PREFACE.len(),
            frame: None,
            stream: None,
            decoder: hpack::Decoder::default(),
            block: Vec::new(),
            decoded: 0,
        }
    }

    fn inspect(&mut self, data: &[u8]) -> Inspection {
        loop {
            let mut frame = match self.frame.take() {
                Some(frame) => frame,
                None => match self.next_frame(data) {
                    Ok(frame) => frame,
                    Err(inspection) => return inspection,
                },
            };
            if let Some(fragment) = &mut frame.fragment {
                let available = data.len().min(fragment.end);
                if available > fragment.offset {
                    self.block
                        .extend_from_slice(&data[fragment.offset..available]);
                    fragment.offset = available;
                    if let Some(result) = self.decode_available() {
                        return result;
                    }
                }
                if fragment.last && fragment.offset == fragment.end {
                    return Inspection::NoHost;
                }
            }
            if data.len() < frame.end {
                self.frame = Some(frame);
                return Inspection::NeedMore;
            }
            self.offset = frame.end;
        }
    }

    fn next_frame(&mut self, data: &[u8]) -> Result<Frame, Inspection> {
        let payload = self.offset + FRAME_HEADER;
        let header = data.get(self.offset..payload).ok_or(Inspection::NeedMore)?;
        let length = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
        let (kind, flags) = (header[3], header[4]);
        let stream = u32::from_be_bytes(header[5..9].try_into().unwrap()) & 0x7fff_ffff;
        let end = payload + length;
        let ack = flags & ACK != 0;
        if length > MAX_FRAME
            || (self.offset == HTTP2_PREFACE.len() && (kind != SETTINGS || ack))
            || (kind == SETTINGS
                && (stream != 0 || if ack { length != 0 } else { length % 6 != 0 }))
        {
            return Err(Inspection::NoHost);
        }
        match self.stream {
            Some(expected) if kind != CONTINUATION || stream != expected => {
                return Err(Inspection::NoHost)
            }
            None if kind == CONTINUATION || kind == HEADERS && stream == 0 => {
                return Err(Inspection::NoHost)
            }
            _ => {}
        }
        if !matches!(kind, HEADERS | CONTINUATION) {
            return Ok(Frame {
                end,
                fragment: None,
            });
        }

        let mut offset = payload;
        let mut fragment_end = end;
        if kind == HEADERS {
            if flags & PADDED != 0 {
                if length == 0 {
                    return Err(Inspection::NoHost);
                }
                let padding = usize::from(*data.get(payload).ok_or(Inspection::NeedMore)?);
                if padding >= length {
                    return Err(Inspection::NoHost);
                }
                offset += 1;
                fragment_end -= padding;
            }
            if flags & PRIORITY != 0 {
                offset += 5;
                if offset > fragment_end {
                    return Err(Inspection::NoHost);
                }
            }
            self.stream = Some(stream);
        }
        Ok(Frame {
            end,
            fragment: Some(Fragment {
                offset,
                end: fragment_end,
                last: flags & END_HEADERS != 0,
            }),
        })
    }

    fn decode_available(&mut self) -> Option<Inspection> {
        let mut input = &self.block[self.decoded..];
        let mut authority = None;
        let mut host = None;
        let mut invalid = false;
        while !input.is_empty() {
            let parsed = self.decoder.next(&mut input, |name, value| {
                if value.is_empty() {
                    return;
                }
                match name {
                    b":authority" => authority = Some(host_field(value)),
                    b"host" => host = Some(host_field(value)),
                    _ => {}
                }
            });
            match parsed {
                Ok(()) => {}
                Err(hpack::DecodeError::Incomplete) => break,
                Err(hpack::DecodeError::Invalid) => {
                    invalid = true;
                    break;
                }
            }
            if authority.is_some() {
                break;
            }
        }
        if input.is_empty() {
            self.block.clear();
            self.decoded = 0;
        } else {
            self.decoded = self.block.len() - input.len();
        }
        authority.or(host).or(invalid.then_some(Inspection::NoHost))
    }
}
