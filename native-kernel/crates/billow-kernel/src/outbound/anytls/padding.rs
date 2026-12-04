use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, LazyLock, Mutex};

use rand::Rng;
use tokio::io::{AsyncWrite, AsyncWriteExt};

use super::{AUTH_HEADER, HEADER, MAX_FRAME};

// The protocol's default scheme, including the auth padding at index zero.
const DEFAULT_SCHEME: &[u8] = b"stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";

static DEFAULT: LazyLock<Arc<Scheme>> =
    LazyLock::new(|| Arc::new(Scheme::parse(DEFAULT_SCHEME).expect("default AnyTLS padding")));

const MAX_AUTH_PADDING: usize = 16 * 1024 - AUTH_HEADER;

#[derive(Clone, Copy)]
enum Step {
    Check,
    Size(i64, i64),
}

impl Step {
    fn parse(value: &str) -> Option<Self> {
        if value == "c" {
            return Some(Self::Check);
        }
        let (min, max) = value.split_once('-')?;
        let min: i64 = min.parse().ok()?;
        let max: i64 = max.parse().ok()?;
        (min > 0 && max > 0).then_some(Self::Size(min.min(max), min.max(max)))
    }

    fn size(self) -> Option<usize> {
        match self {
            Self::Check => None,
            Self::Size(min, max) if min == max => Some(min as usize),
            Self::Size(min, max) => Some(rand::thread_rng().gen_range(min..max) as usize),
        }
    }
}

pub(super) struct Scheme {
    stop: u32,
    steps: BTreeMap<u32, Vec<Step>>,
    digest: String,
}

impl Scheme {
    fn parse(raw: &[u8]) -> Option<Self> {
        let mut stop = None;
        let mut steps = BTreeMap::new();
        for (key, value) in std::str::from_utf8(raw)
            .ok()?
            .split('\n')
            .filter_map(|line| line.split_once('='))
        {
            if key == "stop" {
                stop = value.parse().ok();
            } else if let Ok(packet) = key.parse::<u32>() {
                let rule: Vec<_> = value.split(',').filter_map(Step::parse).collect();
                // The peer reads authentication together with its entire padding
                // from the first TLS record.
                if packet == 0 {
                    if matches!(rule.first(), Some(Step::Size(_, max)) if *max > MAX_AUTH_PADDING as i64)
                    {
                        return None;
                    }
                } else {
                    // Bound the possible waste per write to one max frame.
                    let max_bytes = rule
                        .iter()
                        .map(|step| match step {
                            Step::Check => 0,
                            Step::Size(_, max) => (*max as u64) + HEADER as u64,
                        })
                        .fold(0, u64::saturating_add);
                    if max_bytes > (MAX_FRAME + HEADER) as u64 {
                        return None;
                    }
                }
                steps.insert(packet, rule);
            }
        }
        Some(Self {
            stop: stop?,
            steps,
            digest: hex::encode(crate::keys::md5(raw)),
        })
    }

    pub(super) fn authentication_size(&self) -> u16 {
        self.steps
            .get(&0)
            .and_then(|steps| steps.first())
            .and_then(|step| step.size())
            .map_or(0, |size| size as u16)
    }

    pub(super) fn digest(&self) -> &str {
        &self.digest
    }
}

/// Each configured outbound shares its scheme with new and reused carriers.
#[derive(Default)]
pub(super) struct Padding(Mutex<Option<Arc<Scheme>>>);

impl Padding {
    pub(super) fn current(&self) -> Arc<Scheme> {
        self.0
            .lock()
            .expect("AnyTLS padding")
            .clone()
            .unwrap_or_else(|| DEFAULT.clone())
    }

    pub(super) fn update(&self, raw: &[u8]) {
        if let Some(scheme) = Scheme::parse(raw) {
            *self.0.lock().expect("AnyTLS padding") = Some(Arc::new(scheme));
        } else {
            tracing::debug!("AnyTLS peer supplied an invalid padding scheme");
        }
    }
}

pub(super) struct Writer {
    packet: u32,
    enabled: bool,
    settings: Vec<u8>,
}

impl Writer {
    pub(super) fn new(settings: Vec<u8>) -> Self {
        Self {
            packet: 0,
            enabled: true,
            settings,
        }
    }

    pub(super) async fn write(
        &mut self,
        stream: &mut (impl AsyncWrite + Unpin),
        padding: Option<&Padding>,
        mut data: Vec<u8>,
    ) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        if !self.settings.is_empty() {
            let mut first = std::mem::take(&mut self.settings);
            first.extend_from_slice(&data);
            data = first;
        }
        if let Some(padding) = padding.filter(|_| self.enabled) {
            self.packet += 1;
            let scheme = padding.current();
            if self.packet < scheme.stop {
                if let Some(steps) = scheme.steps.get(&self.packet) {
                    return write_padded(stream, &data, steps).await;
                }
            } else {
                self.enabled = false;
            }
        }
        stream.write_all(&data).await
    }
}

async fn write_padded(
    writer: &mut (impl AsyncWrite + Unpin),
    mut data: &[u8],
    steps: &[Step],
) -> io::Result<()> {
    let mut scratch = Vec::new();
    for step in steps {
        let Some(size) = step.size() else {
            if data.is_empty() {
                break;
            }
            continue;
        };
        if data.len() > size {
            writer.write_all(&data[..size]).await?;
            data = &data[size..];
        } else {
            let waste = if data.is_empty() {
                size
            } else {
                size.saturating_sub(data.len() + HEADER)
            };
            if waste == 0 {
                writer.write_all(data).await?;
            } else {
                scratch.clear();
                scratch.extend_from_slice(data);
                // cmdWaste, stream ID zero, two-byte length and zero payload.
                scratch.extend_from_slice(&[0; HEADER - 2]);
                scratch.extend_from_slice(&(waste as u16).to_be_bytes());
                scratch.resize(scratch.len() + waste, 0);
                writer.write_all(&scratch).await?;
            }
            data = &[];
        }
        writer.flush().await?;
    }
    writer.write_all(data).await
}
