use std::{collections::HashMap, fmt};

use tokio::sync::mpsc::Sender;
use tracing::{Event, Subscriber};
use tracing_subscriber::{Layer, layer::SubscriberExt, util::SubscriberInitExt};
use xguard_version::Version;

use crate::proto::common::LogEntry;

pub fn init_tracing(own_version: &Version, level: &str, logs_tx: Option<Sender<LogEntry>>) {
    let subscriber = tracing_subscriber::registry();
    let subscriber =
        xguard_version::tracing::with_version_formatters(own_version, level, subscriber);

    if let Some(tx) = logs_tx {
        let sender_layer = LogSenderLayer::new(tx);
        subscriber.with(sender_layer).init();
    } else {
        subscriber.init();
    }

    info!("Tracing initialized");
}

/// Target for log lines that stay on this host: written to the local log, never forwarded to
/// Core with the setup logs (for example the generated adoption token).
pub(crate) const LOCAL_LOG_TARGET: &str = "xguard_gateway::local";

/// A tracing layer that sends log entries to a gRPC logs channel.
pub struct LogSenderLayer {
    logs_tx: Sender<LogEntry>,
}

impl LogSenderLayer {
    #[must_use]
    pub const fn new(logs_tx: Sender<LogEntry>) -> Self {
        Self { logs_tx }
    }
}

impl<S> Layer<S> for LogSenderLayer
where
    S: Subscriber,
{
    fn on_event(&self, event: &Event<'_>, _ctx: tracing_subscriber::layer::Context<'_, S>) {
        if self.logs_tx.is_closed() || event.metadata().target() == LOCAL_LOG_TARGET {
            return;
        }

        let mut visitor = LogVisitor::default();
        event.record(&mut visitor);

        let entry = LogEntry {
            level: event.metadata().level().to_string(),
            target: event.metadata().target().to_string(),
            message: visitor.message,
            timestamp: chrono::Utc::now().to_rfc3339(),
            fields: visitor.fields,
        };

        // Drop the buffer overflow error for now
        let _ = self.logs_tx.try_send(entry);
    }
}

#[derive(Default)]
struct LogVisitor {
    message: String,
    fields: HashMap<String, String>,
}

impl tracing::field::Visit for LogVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
        let value_str = format!("{value:?}");
        if field.name() == "message" {
            self.message = value_str;
        } else {
            self.fields.insert(field.name().to_string(), value_str);
        }
    }
}

#[cfg(test)]
mod tests {
    use tracing_subscriber::layer::SubscriberExt;

    use super::*;

    /// The generated adoption token is printed to the local log only: setup logs are streamed
    /// to whoever opened the setup session, so it must never be in them.
    #[test]
    fn local_lines_are_not_forwarded_to_core() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let subscriber = tracing_subscriber::registry().with(LogSenderLayer::new(tx));
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: LOCAL_LOG_TARGET, "Gateway adoption token: secret-value");
            tracing::info!("forwarded line");
        });
        let entry = rx.try_recv().unwrap();
        assert!(entry.message.contains("forwarded line"));
        assert!(rx.try_recv().is_err());
    }
}
