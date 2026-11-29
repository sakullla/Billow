use std::path::{Path, PathBuf};

use serde_yaml::Value;
use sha2::{Digest, Sha256};

pub(crate) fn header_pairs(value: Option<&Value>) -> Result<Vec<(&str, &str)>, String> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let mapping = value.as_mapping().ok_or("header must be a mapping")?;
    let mut headers = Vec::new();
    for (name, value) in mapping {
        let name = name.as_str().ok_or("header names must be strings")?;
        match value {
            Value::String(value) => headers.push((name, value.as_str())),
            Value::Sequence(items) => {
                for item in items {
                    let value = item.as_str().ok_or_else(|| {
                        format!("header '{name}' values must be strings")
                    })?;
                    headers.push((name, value));
                }
            }
            _ => return Err(format!("header '{name}' must be a string or a list of strings")),
        }
    }
    Ok(headers)
}

pub(crate) fn default_http_cache<'a>(
    base_dir: &Path,
    url: &str,
    headers: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> PathBuf {
    let mut hash = Sha256::new();
    hash.update(url.as_bytes());
    for (key, value) in headers {
        hash.update((key.len() as u64).to_le_bytes());
        hash.update(key.as_bytes());
        hash.update((value.len() as u64).to_le_bytes());
        hash.update(value.as_bytes());
    }
    base_dir.join(".billow-provider-cache").join(format!("{:x}", hash.finalize()))
}
