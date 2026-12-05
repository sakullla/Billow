use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::etag::{cache_key, read_record, request_scope};

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct Info {
    upload: i64,
    download: i64,
    total: i64,
    expire: i64,
}

impl Info {
    pub(super) fn from_header(header: &str) -> Option<Self> {
        if header.trim().is_empty() {
            return None;
        }
        let mut info = Self::default();
        for field in header.split(';') {
            let Some((name, value)) = field.split_once('=') else { continue };
            let name = name.trim();
            let counter = if name.eq_ignore_ascii_case("upload") {
                &mut info.upload
            } else if name.eq_ignore_ascii_case("download") {
                &mut info.download
            } else if name.eq_ignore_ascii_case("total") {
                &mut info.total
            } else if name.eq_ignore_ascii_case("expire") {
                &mut info.expire
            } else {
                continue;
            };
            let value = value.trim();
            if let Ok(integer) = value.parse::<i64>() {
                *counter = integer;
            } else if let Ok(decimal) = value.parse::<f64>() {
                if (i64::MIN as f64..-(i64::MIN as f64)).contains(&decimal) {
                    *counter = decimal as i64;
                }
            }
        }
        Some(info)
    }
}

#[derive(Debug, Deserialize, Serialize)]
struct Record {
    scope: [u8; 32],
    info: Info,
}

pub(super) struct Cache {
    path: PathBuf,
    scope: [u8; 32],
}

impl Cache {
    pub(super) fn new(
        base_dir: &Path,
        payload: &Path,
        url: &str,
        headers: &[(String, String)],
        user_agent: &str,
        proxy: Option<&str>,
    ) -> Self {
        Self {
            path: base_dir.join(".billow-provider-cache").join("subscriptions").join(cache_key(payload)),
            scope: request_scope(url, headers, user_agent, proxy),
        }
    }

    pub(super) fn read(&self) -> Option<Info> {
        let record: Record = read_record(&self.path)?;
        (record.scope == self.scope).then_some(record.info)
    }

    pub(super) fn update(&self, info: Info) -> Update {
        Update {
            path: self.path.clone(),
            record: Record { scope: self.scope, info },
        }
    }
}

#[derive(Debug)]
pub(super) struct Update {
    path: PathBuf,
    record: Record,
}

impl Update {
    pub(super) fn info(&self) -> Info {
        self.record.info
    }

    pub(super) fn commit(self) {
        let result = serde_json::to_vec(&self.record)
            .map_err(io::Error::other)
            .and_then(|bytes| super::write_http_cache(&self.path, &bytes));
        if let Err(error) = result {
            tracing::debug!(%error, "could not update provider subscription cache");
        }
    }
}
