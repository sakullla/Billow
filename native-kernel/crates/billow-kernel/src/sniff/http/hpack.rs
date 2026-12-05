use std::borrow::Cow;
use std::collections::VecDeque;

use crate::outbound::h3::huffman_decode;

const MAX_TABLE_SIZE: usize = 4096;
const FIELD_OVERHEAD: usize = 32;

pub(super) enum DecodeError {
    Incomplete,
    Invalid,
}

struct Header {
    name: Vec<u8>,
    value: Vec<u8>,
}

impl Header {
    fn size(&self) -> usize {
        FIELD_OVERHEAD + self.name.len() + self.value.len()
    }
}

pub(super) struct Decoder {
    table: VecDeque<Header>,
    capacity: usize,
    used: usize,
    started: bool,
}

impl Default for Decoder {
    fn default() -> Self {
        Self {
            table: VecDeque::new(),
            capacity: MAX_TABLE_SIZE,
            used: 0,
            started: false,
        }
    }
}

impl Decoder {
    /// Decode one representation. An incomplete field leaves the input and
    /// dynamic table untouched so the next fragment can complete it.
    pub fn next(
        &mut self,
        input: &mut &[u8],
        mut field: impl FnMut(&[u8], &[u8]),
    ) -> Result<(), DecodeError> {
        let mut cursor = *input;
        let first = *cursor.first().ok_or(DecodeError::Incomplete)?;
        if first & 0x80 != 0 {
            let index = integer(&mut cursor, 7)?;
            let (name, value) = self.lookup(index)?;
            field(name, value);
            self.started = true;
        } else if first & 0xe0 == 0x20 {
            let requested = integer(&mut cursor, 5)?;
            if self.started || requested > MAX_TABLE_SIZE {
                return Err(DecodeError::Invalid);
            }
            self.capacity = requested;
            self.evict();
        } else {
            let insert = first & 0x40 != 0;
            let index = integer(&mut cursor, if insert { 6 } else { 4 })?;
            let literal_name = if index == 0 {
                Some(string(&mut cursor)?)
            } else {
                None
            };
            let literal_value = string(&mut cursor)?;
            // Wait until both strings are available before decompressing either.
            let name = match literal_name {
                Some(name) => name.decode()?,
                None => Cow::Borrowed(self.lookup(index)?.0),
            };
            let value = literal_value.decode()?;
            field(&name, &value);
            if insert {
                let size = FIELD_OVERHEAD + name.len() + value.len();
                if size > self.capacity {
                    self.table.clear();
                    self.used = 0;
                } else {
                    self.table.push_front(Header {
                        name: name.into_owned(),
                        value: value.into_owned(),
                    });
                    self.used += size;
                    self.evict();
                }
            }
            self.started = true;
        }
        *input = cursor;
        Ok(())
    }

    fn lookup(&self, index: usize) -> Result<(&[u8], &[u8]), DecodeError> {
        let index = index.checked_sub(1).ok_or(DecodeError::Invalid)?;
        if let Some((name, value)) = STATIC_TABLE.get(index) {
            Ok((name.as_bytes(), value.as_bytes()))
        } else {
            let entry = self
                .table
                .get(index - STATIC_TABLE.len())
                .ok_or(DecodeError::Invalid)?;
            Ok((&entry.name, &entry.value))
        }
    }

    fn evict(&mut self) {
        while self.used > self.capacity {
            let entry = self.table.pop_back().expect("nonempty HPACK table");
            self.used -= entry.size();
        }
    }
}

fn integer(input: &mut &[u8], width: u32) -> Result<usize, DecodeError> {
    let (first, rest) = input.split_first().ok_or(DecodeError::Incomplete)?;
    *input = rest;
    let mask = (1 << width) - 1;
    let mut result = u32::from(*first) & mask;
    if result == mask {
        for shift in (0..32).step_by(7) {
            let (next, rest) = input.split_first().ok_or(DecodeError::Incomplete)?;
            *input = rest;
            let contribution = u32::from(next & 0x7f);
            if contribution > u32::MAX >> shift {
                return Err(DecodeError::Invalid);
            }
            result = result
                .checked_add(contribution << shift)
                .ok_or(DecodeError::Invalid)?;
            if next & 0x80 == 0 {
                return Ok(result as usize);
            }
        }
        return Err(DecodeError::Invalid);
    }
    Ok(result as usize)
}

struct Encoded<'a> {
    data: &'a [u8],
    huffman: bool,
}

fn string<'a>(input: &mut &'a [u8]) -> Result<Encoded<'a>, DecodeError> {
    let first = *input.first().ok_or(DecodeError::Incomplete)?;
    let length = integer(input, 7)?;
    let (data, rest) = input
        .split_at_checked(length)
        .ok_or(DecodeError::Incomplete)?;
    *input = rest;
    Ok(Encoded {
        data,
        huffman: first & 0x80 != 0,
    })
}

impl<'a> Encoded<'a> {
    fn decode(self) -> Result<Cow<'a, [u8]>, DecodeError> {
        if self.huffman {
            huffman_decode(self.data)
                .map(Cow::Owned)
                .map_err(|_| DecodeError::Invalid)
        } else {
            Ok(Cow::Borrowed(self.data))
        }
    }
}

// RFC 7541 Appendix A, ordered by the one-based wire index.
const STATIC_TABLE: [(&str, &str); 61] = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];
