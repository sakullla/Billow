use std::borrow::Cow;
use std::fmt;

use serde::de::{self, MapAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::value::RawValue;
use serde_yaml::{Mapping, Value};

use super::PACKET_CONFIG_JSON;

/// Keep the inline node list borrowed while staging top-level device options.
pub(crate) struct PacketDocument<'a> {
    pub(crate) fields: Mapping,
    pub(crate) proxies: Option<Cow<'a, RawValue>>,
}

impl<'a> PacketDocument<'a> {
    pub(crate) fn parse(bytes: &'a [u8]) -> Result<Option<Self>, serde_json::Error> {
        let Some(json) = bytes.strip_prefix(PACKET_CONFIG_JSON.as_bytes()) else {
            return Ok(None);
        };
        if !json.trim_ascii_start().starts_with(b"{") {
            return Ok(None);
        }
        serde_json::from_slice(json).map(Some)
    }
}

impl<'de> Deserialize<'de> for PacketDocument<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Object;

        impl<'de> Visitor<'de> for Object {
            type Value = PacketDocument<'de>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a packet tunnel configuration object")
            }

            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut fields = Mapping::new();
                let mut proxies = None;
                while let Some(name) = map.next_key::<String>()? {
                    let value = if name == "proxies" {
                        proxies = Some(Cow::Borrowed(map.next_value()?));
                        Value::Null
                    } else {
                        map.next_value()?
                    };
                    if fields.insert(Value::String(name.clone()), value).is_some() {
                        return Err(de::Error::custom(format!("duplicate entry {name:?}")));
                    }
                }
                Ok(PacketDocument { fields, proxies })
            }
        }

        deserializer.deserialize_map(Object)
    }
}

impl Serialize for PacketDocument<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.fields.len()))?;
        for (key, value) in &self.fields {
            match self.proxies.as_deref().filter(|_| key.as_str() == Some("proxies")) {
                Some(raw) => map.serialize_entry(key, raw)?,
                None => map.serialize_entry(key, value)?,
            }
        }
        map.end()
    }
}
