/// Line logger: `HH:MM:SS.mmm LEVEL target: message field=value ...`.
pub fn install_line_logger(max_level: tracing::Level, log_bus: crate::LogBus, stderr: bool) {
    struct LineLogger {
        max_level: tracing::Level,
        log_bus: crate::LogBus,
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
            *metadata.level() <= self.max_level
        }
        fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
            Some(self.max_level.into())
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
            let subscribed = self.log_bus.has_subscribers();
            if !self.enabled(metadata) || (!self.stderr && !subscribed) {
                return;
            }
            let mut fields = String::new();
            event.record(&mut Fields(&mut fields));
            if self.stderr {
                eprintln!(
                    "[{} {:<5} {}]{}{}",
                    now_stamp(),
                    metadata.level(),
                    metadata.target(),
                    if fields.is_empty() { "" } else { " " },
                    fields
                );
            }
            let level = match *metadata.level() {
                tracing::Level::ERROR => "error",
                tracing::Level::WARN => "warning",
                tracing::Level::INFO => "info",
                tracing::Level::DEBUG | tracing::Level::TRACE => "debug",
            };
            if subscribed && !fields.is_empty() {
                self.log_bus.publish(level, fields);
            }
        }
    }
    let _ = tracing::subscriber::set_global_default(LineLogger { max_level, log_bus, stderr });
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
