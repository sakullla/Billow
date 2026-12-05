use std::sync::{
    Arc,
    atomic::{AtomicU8, AtomicUsize, Ordering},
};
use tokio::sync::broadcast;
use tracing::{Level, level_filters::LevelFilter};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub(crate) enum LogLevel {
    Trace,
    Debug,
    Info,
    Warning,
    Error,
    Silent,
}

impl LogLevel {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        [
            Self::Debug,
            Self::Info,
            Self::Warning,
            Self::Error,
            Self::Silent,
        ]
        .into_iter()
        .find(|level| text.eq_ignore_ascii_case(level.as_str()))
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "trace",
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Silent => "silent",
        }
    }

    pub(crate) fn from_config(config: &crate::Config) -> Self {
        config
            .log_level
            .as_deref()
            .and_then(Self::parse)
            .unwrap_or(Self::Info)
    }

    fn tracing(level: Level) -> Self {
        match level {
            Level::TRACE => Self::Trace,
            Level::DEBUG => Self::Debug,
            Level::INFO => Self::Info,
            Level::WARN => Self::Warning,
            Level::ERROR => Self::Error,
        }
    }

    pub(crate) fn includes_record(self, record: &str) -> bool {
        let level = if record == "warn" {
            Self::Warning
        } else {
            Self::parse(record).unwrap_or(Self::Info)
        };
        level >= self
    }
}

/// A log line published to controller subscribers.
#[derive(Debug, Clone)]
pub struct LogRecord {
    pub level: &'static str,
    pub payload: String,
}

#[derive(Debug)]
struct LogFilters {
    output: AtomicU8,
    // Number of active controller streams interested in each event severity.
    streams: [AtomicUsize; LogLevel::Silent as usize],
}

#[derive(Clone, Debug)]
pub struct LogBus {
    sender: broadcast::Sender<LogRecord>,
    filters: Arc<LogFilters>,
}

impl Default for LogBus {
    fn default() -> Self {
        Self::new()
    }
}

impl LogBus {
    pub fn new() -> Self {
        let (sender, _) = broadcast::channel(1024);
        Self {
            sender,
            filters: Arc::new(LogFilters {
                output: AtomicU8::new(LogLevel::Info as u8),
                streams: Default::default(),
            }),
        }
    }

    pub fn publish(&self, level: &'static str, payload: impl Into<String>) {
        let _ = self.sender.send(LogRecord {
            level,
            payload: payload.into(),
        });
    }

    pub(crate) fn set_output_level(&self, level: LogLevel) {
        self.filters.output.store(level as u8, Ordering::Relaxed);
    }

    pub(crate) fn output_level(&self) -> LogLevel {
        use LogLevel::*;
        [Trace, Debug, Info, Warning, Error, Silent]
            [self.filters.output.load(Ordering::Relaxed) as usize]
    }

    pub(crate) fn subscribe(&self, level: LogLevel) -> LogSubscription<'_> {
        let records = self.sender.subscribe();
        let interests = &self.filters.streams[level as usize..];
        for counter in interests {
            counter.fetch_add(1, Ordering::Relaxed);
        }
        LogSubscription { records, interests }
    }

    fn subscribed(&self, level: LogLevel) -> bool {
        self.filters.streams[level as usize].load(Ordering::Relaxed) != 0
    }

    /// Install the process tracing subscriber before starting a CLI or VPN host.
    pub fn install_config_logger(&self, config: &crate::Config, stderr: bool) {
        self.set_output_level(LogLevel::from_config(config));
        install_logger(self.clone(), stderr);
    }
}

pub(crate) struct LogSubscription<'a> {
    pub(crate) records: broadcast::Receiver<LogRecord>,
    interests: &'a [AtomicUsize],
}

impl Drop for LogSubscription<'_> {
    fn drop(&mut self) {
        for counter in self.interests {
            counter.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// Line logger: `HH:MM:SS.mmm LEVEL target: message field=value ...`.
pub fn install_line_logger(max_level: Level, log_bus: LogBus, stderr: bool) {
    log_bus.set_output_level(LogLevel::tracing(max_level));
    install_logger(log_bus, stderr);
}

fn install_logger(log_bus: LogBus, stderr: bool) {
    struct LineLogger {
        log_bus: LogBus,
        stderr: bool,
    }
    struct Fields<'a>(&'a mut String);
    impl tracing::field::Visit for Fields<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            use std::fmt::Write as _;
            if !self.0.is_empty() {
                self.0.push(' ');
            }
            let _ = write!(self.0, "{}={:?}", field.name(), value);
        }
    }
    impl tracing::Subscriber for LineLogger {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            let level = LogLevel::tracing(*metadata.level());
            (self.stderr && level >= self.log_bus.output_level()) || self.log_bus.subscribed(level)
        }
        fn register_callsite(
            &self,
            _: &'static tracing::Metadata<'static>,
        ) -> tracing::subscriber::Interest {
            // Both PATCH and a newly connected /logs reader affect existing callsites.
            tracing::subscriber::Interest::sometimes()
        }
        fn max_level_hint(&self) -> Option<LevelFilter> {
            Some(LevelFilter::TRACE)
        }
        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
        fn enter(&self, _span: &tracing::span::Id) {}
        fn exit(&self, _span: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            let metadata = event.metadata();
            let severity = LogLevel::tracing(*metadata.level());
            let subscribed = self.log_bus.subscribed(severity);
            let print = self.stderr && severity >= self.log_bus.output_level();
            if !print && !subscribed {
                return;
            }
            let mut fields = String::new();
            event.record(&mut Fields(&mut fields));
            if print {
                eprintln!(
                    "[{} {:<5} {}]{}{}",
                    now_stamp(),
                    metadata.level(),
                    metadata.target(),
                    if fields.is_empty() { "" } else { " " },
                    fields
                );
            }
            if subscribed && !fields.is_empty() {
                self.log_bus.publish(severity.as_str(), fields);
            }
        }
    }
    let _ = tracing::subscriber::set_global_default(LineLogger { log_bus, stderr });
}

fn now_stamp() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let millis = now.as_millis() % 1000;
    let secs = now.as_secs() % 86_400;
    format!(
        "{:02}:{:02}:{:02}.{:03}",
        secs / 3600,
        secs / 60 % 60,
        secs % 60,
        millis
    )
}
