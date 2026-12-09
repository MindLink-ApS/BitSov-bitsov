//! Scoped log capture that other test threads cannot switch off.
//!
//! tracing caches each callsite's interest across all threads. When a callsite
//! is first hit on a thread with no subscriber (a spawned task, another test)
//! while no other dispatcher is alive, it is cached as "never" and a capture
//! installed later with `set_default` or `with_subscriber` sees nothing. A
//! permanent fallback dispatcher keeps every callsite at "sometimes", so each
//! event is checked against the current scoped subscriber.

use std::sync::OnceLock;

struct InterestFallback;

impl tracing::Subscriber for InterestFallback {
    fn register_callsite(&self, _: &'static tracing::Metadata<'static>) -> tracing::subscriber::Interest {
        tracing::subscriber::Interest::sometimes()
    }

    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        false
    }

    fn max_level_hint(&self) -> Option<tracing::metadata::LevelFilter> {
        None
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, _: &tracing::Event<'_>) {}
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// Call before installing a scoped subscriber. The fallback is never the
/// global default, so tests that capture other threads are unaffected.
pub fn preserve_scoped_interest() {
    static FALLBACK: OnceLock<tracing::Dispatch> = OnceLock::new();
    FALLBACK.get_or_init(|| tracing::Dispatch::new(InterestFallback));
}
