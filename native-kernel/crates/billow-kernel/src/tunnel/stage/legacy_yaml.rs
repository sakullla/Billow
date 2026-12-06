use std::borrow::Cow;
use std::mem::MaybeUninit;

use serde_json::value::RawValue;
use serde_yaml::Value;
use unsafe_libyaml as yaml;

use crate::config::packet::PacketDocument;

/// Convert large inline lists without retaining the YAML event tape for every node.
pub(super) fn compact(source: &str) -> Option<PacketDocument<'static>> {
    let mut parser = Parser::new(source)?;
    parser.expect(yaml::YAML_STREAM_START_EVENT)?;
    parser.expect(yaml::YAML_DOCUMENT_START_EVENT)?;
    parser.expect(yaml::YAML_MAPPING_START_EVENT)?;
    let mut nodes = None;
    loop {
        let key = parser.next()?;
        if key.kind == yaml::YAML_MAPPING_END_EVENT {
            break;
        }
        if key.kind != yaml::YAML_SCALAR_EVENT {
            return None;
        }
        let value = parser.next()?;
        if key.proxies_key {
            if nodes.is_some() || value.kind != yaml::YAML_SEQUENCE_START_EVENT {
                return None;
            }
            nodes = Some(read_nodes(source, &mut parser, value)?);
        } else {
            parser.node_end(value)?;
        }
    }
    parser.expect(yaml::YAML_DOCUMENT_END_EVENT)?;
    parser.expect(yaml::YAML_STREAM_END_EVENT)?;

    let (start, end, proxies) = nodes?;
    let removed = end.end.checked_sub(start.start)?;
    let mut stub = String::with_capacity(source.len().saturating_sub(removed) + 4);
    stub.push_str(source.get(..start.start)?);
    if start.block {
        // A block list may use the same indentation as its key. A flow
        // value on the following line must use a deeper indentation.
        stub.push_str(" []\n");
        stub.extend(std::iter::repeat_n(' ', end.column));
    } else {
        stub.push_str("[]");
    }
    stub.push_str(source.get(end.end..)?);
    let value = serde_yaml::from_str(&stub).ok()?;
    if !json_compatible(&value) {
        return None;
    }
    let Value::Mapping(fields) = value else {
        return None;
    };
    Some(PacketDocument {
        fields,
        proxies: Some(Cow::Owned(proxies)),
    })
}

fn read_nodes(
    source: &str,
    parser: &mut Parser<'_>,
    sequence: Event,
) -> Option<(Event, Event, Box<RawValue>)> {
    let mut json = vec![b'['];
    let mut node = parser.next()?;
    while node.kind != yaml::YAML_SEQUENCE_END_EVENT {
        if node.kind != yaml::YAML_MAPPING_START_EVENT {
            return None;
        }
        let end = parser.node_end(node)?;
        let slice = source.get(node.start..end)?;
        let value: Value = if node.block {
            // Restore the first key's indentation. Later lines already carry it.
            serde_yaml::from_str(&format!("{:width$}{slice}", "", width = node.column)).ok()?
        } else {
            serde_yaml::from_str(slice).ok()?
        };
        if !json_compatible(&value) {
            return None;
        }
        if json.len() > 1 {
            json.push(b',');
        }
        serde_json::to_writer(&mut json, &value).ok()?;
        node = parser.next()?;
    }
    json.push(b']');
    let json = String::from_utf8(json).ok()?;
    Some((sequence, node, RawValue::from_string(json).ok()?))
}

fn json_compatible(value: &Value) -> bool {
    match value {
        Value::Tagged(_) => false,
        Value::Mapping(mapping) => mapping
            .iter()
            .all(|(key, value)| key.is_string() && json_compatible(key) && json_compatible(value)),
        Value::Sequence(items) => items.iter().all(json_compatible),
        Value::Number(value) => !value.is_nan() && !value.is_infinite(),
        Value::String(value) => !value.chars().any(|character| {
            matches!(
                character,
                '\u{7f}'..='\u{9f}' | '\u{2028}' | '\u{2029}' | '\u{fffe}' | '\u{ffff}'
            )
        }),
        Value::Bool(_) | Value::Null => true,
    }
}

#[derive(Clone, Copy)]
struct Event {
    kind: yaml::yaml_event_type_t,
    start: usize,
    end: usize,
    column: usize,
    block: bool,
    proxies_key: bool,
}

struct Parser<'a> {
    raw: Box<MaybeUninit<yaml::yaml_parser_t>>,
    _source: &'a str,
}

impl<'a> Parser<'a> {
    fn new(source: &'a str) -> Option<Self> {
        let mut raw = Box::<MaybeUninit<yaml::yaml_parser_t>>::new(MaybeUninit::uninit());
        let ptr = raw.as_mut_ptr();
        // libyaml keeps pointers to its parser and the input until deletion.
        unsafe {
            if yaml::yaml_parser_initialize(ptr).fail {
                return None;
            }
            yaml::yaml_parser_set_encoding(ptr, yaml::YAML_UTF8_ENCODING);
            yaml::yaml_parser_set_input_string(ptr, source.as_ptr(), source.len() as u64);
        }
        Some(Self {
            raw,
            _source: source,
        })
    }

    fn expect(&mut self, kind: yaml::yaml_event_type_t) -> Option<()> {
        (self.next()?.kind == kind).then_some(())
    }

    fn node_end(&mut self, node: Event) -> Option<usize> {
        use yaml::*;
        if node.kind == YAML_SCALAR_EVENT {
            return Some(node.end);
        }
        if !matches!(
            node.kind,
            YAML_MAPPING_START_EVENT | YAML_SEQUENCE_START_EVENT
        ) {
            return None;
        }
        let mut depth = 1;
        loop {
            let event = self.next()?;
            match event.kind {
                YAML_MAPPING_START_EVENT | YAML_SEQUENCE_START_EVENT => depth += 1,
                YAML_MAPPING_END_EVENT | YAML_SEQUENCE_END_EVENT => depth -= 1,
                YAML_SCALAR_EVENT => {}
                _ => return None,
            }
            if depth == 0 {
                return Some(event.end);
            }
        }
    }

    fn next(&mut self) -> Option<Event> {
        use yaml::*;
        let mut raw = MaybeUninit::uninit();
        // Event data is owned by libyaml. Keep only marks and scalar flags.
        unsafe {
            if yaml_parser_parse(self.raw.as_mut_ptr(), raw.as_mut_ptr()).fail {
                return None;
            }
            let mut raw = raw.assume_init();
            let mut event = Event {
                kind: raw.type_,
                start: raw.start_mark.index as usize,
                end: raw.end_mark.index as usize,
                column: raw.start_mark.column as usize,
                block: false,
                proxies_key: false,
            };
            let supported = match event.kind {
                YAML_ALIAS_EVENT => false,
                YAML_DOCUMENT_START_EVENT => {
                    let data = raw.data.document_start;
                    data.version_directive.is_null()
                        && data.tag_directives.start == data.tag_directives.end
                }
                YAML_SCALAR_EVENT => {
                    let data = raw.data.scalar;
                    event.proxies_key =
                        std::slice::from_raw_parts(data.value, data.length as usize) == b"proxies";
                    data.anchor.is_null()
                        && data.tag.is_null()
                        && !matches!(
                            data.style,
                            YAML_LITERAL_SCALAR_STYLE | YAML_FOLDED_SCALAR_STYLE
                        )
                }
                YAML_MAPPING_START_EVENT => {
                    let data = raw.data.mapping_start;
                    event.block = data.style == YAML_BLOCK_MAPPING_STYLE;
                    data.anchor.is_null() && data.tag.is_null()
                }
                YAML_SEQUENCE_START_EVENT => {
                    let data = raw.data.sequence_start;
                    event.block = data.style == YAML_BLOCK_SEQUENCE_STYLE;
                    data.anchor.is_null() && data.tag.is_null()
                }
                _ => true,
            };
            yaml_event_delete(&mut raw);
            supported.then_some(event)
        }
    }
}

impl Drop for Parser<'_> {
    fn drop(&mut self) {
        // Construction succeeds only after the parser is initialized.
        unsafe { yaml::yaml_parser_delete(self.raw.as_mut_ptr()) };
    }
}
