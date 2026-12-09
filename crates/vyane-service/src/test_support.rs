//! Test-only fixtures. Directory helpers come from the shared
//! `test-support/fixtures.rs` at the workspace root.

#![allow(clippy::unwrap_used, dead_code)]

#[path = "../../../test-support/fixtures.rs"]
mod fixtures;

#[allow(unused_imports)]
pub use fixtures::*;

/// Record tracing events emitted by `body` on this thread.
///
/// The interest cache is rebuilt after the subscriber is installed, and a
/// process-wide lock keeps parallel tests from caching those callsites as
/// disabled. Field text is the debug form tracing produced. Callers assert
/// that secret bytes never appear in it.
pub fn capture_tracing(body: impl FnOnce()) -> String {
    use std::num::NonZeroU64;
    use std::sync::{Arc, Mutex};
    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Metadata, Subscriber};

    struct Collect(Arc<Mutex<String>>);

    impl Subscriber for Collect {
        fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _span: &Attributes<'_>) -> Id {
            Id::from_non_zero_u64(NonZeroU64::MIN)
        }

        fn record(&self, _span: &Id, _values: &Record<'_>) {}

        fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

        fn event(&self, event: &Event<'_>) {
            struct Recorder<'a>(&'a mut String);

            impl Visit for Recorder<'_> {
                fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
                    use std::fmt::Write;
                    let _ = write!(self.0, "{}={value:?};", field.name());
                }
            }

            let mut buffer = match self.0.lock() {
                Ok(buffer) => buffer,
                Err(poisoned) => poisoned.into_inner(),
            };
            event.record(&mut Recorder(&mut buffer));
        }

        fn enter(&self, _span: &Id) {}

        fn exit(&self, _span: &Id) {}
    }

    static CAPTURE: Mutex<()> = Mutex::new(());
    let _guard = match CAPTURE.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let buffer = Arc::new(Mutex::new(String::new()));
    tracing::subscriber::with_default(Collect(Arc::clone(&buffer)), || {
        tracing::callsite::rebuild_interest_cache();
        body();
    });
    match buffer.lock() {
        Ok(text) => text.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    }
}
