//! The event sink in memory (PLT-2).

use std::sync::{Arc, Mutex, PoisonError};

use pqauth_core::events::{AuditEvent, EventSink, SinkError};
use pqauth_core::ports::BoxFuture;

/// An event sink that keeps each event in memory. A clone shares the events with the original.
#[derive(Debug, Clone, Default)]
pub struct MemoryEventSink(Arc<Mutex<Vec<AuditEvent>>>);

impl MemoryEventSink {
    /// Makes an empty sink.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Gives a copy of each event, in the sequence of recording.
    #[must_use]
    pub fn events(&self) -> Vec<AuditEvent> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl EventSink for MemoryEventSink {
    fn record<'a>(&'a self, event: &'a AuditEvent) -> BoxFuture<'a, Result<(), SinkError>> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(event.clone());
        Box::pin(async { Ok(()) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::now_or_never;
    use pqauth_core::events::{Actor, EventKind, Outcome};
    use pqauth_types::Timestamp;

    #[test]
    fn qa_11_the_event_sink_keeps_each_event_in_the_sequence_of_recording() {
        let sink = MemoryEventSink::new();
        let clone = sink.clone();
        let event = |kind| AuditEvent {
            at: Timestamp::from_unix_micros(1_796_479_391_000_000).unwrap(),
            kind,
            outcome: Outcome::Success,
            actor: Actor::System,
            subject: None,
            method: None,
            client_address: None,
            user_agent: None,
            request_id: None,
        };
        now_or_never(clone.record(&event(EventKind::SignIn)))
            .unwrap()
            .unwrap();
        now_or_never(clone.record(&event(EventKind::UserCreated)))
            .unwrap()
            .unwrap();
        let kinds: Vec<EventKind> = sink.events().into_iter().map(|e| e.kind).collect();
        assert_eq!(kinds, [EventKind::SignIn, EventKind::UserCreated]);
    }
}
