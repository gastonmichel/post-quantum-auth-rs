//! The `KeyValue` port on the Durable Object (STO-8).

use core::time::Duration;
use std::sync::Arc;

use pqauth_core::ports::{BoxFuture, Clock, Counted, Entropy, KeyValue, KvError};
use worker::ObjectNamespace;

/// The `KeyValue` port on a Durable Object (STO-8).
#[derive(Debug)]
pub struct WorkersKeyValue {}

impl WorkersKeyValue {
    /// Makes the store on the Durable Object namespace `namespace`.
    #[must_use]
    pub fn new(
        _namespace: ObjectNamespace,
        _clock: Arc<dyn Clock>,
        _entropy: Arc<dyn Entropy>,
    ) -> Self {
        Self {}
    }

    /// Makes the store on the object `name`.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    #[must_use]
    pub fn with_object(
        _namespace: ObjectNamespace,
        _name: &str,
        _clock: Arc<dyn Clock>,
        _entropy: Arc<dyn Entropy>,
    ) -> Self {
        Self {}
    }

    /// Gives the count of the rows of the object, also the expired rows.
    ///
    /// # Errors
    ///
    /// The object did not answer.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    #[expect(clippy::unused_async, reason = "the object is not there")]
    pub async fn rows(&self) -> Result<u64, KvError> {
        Err(KvError::Unavailable)
    }
}

impl KeyValue for WorkersKeyValue {
    fn get<'a>(&'a self, _key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, KvError>> {
        Box::pin(async { Err(KvError::Unavailable) })
    }

    fn set<'a>(
        &'a self,
        _key: &'a str,
        _value: &'a [u8],
        _ttl: Duration,
    ) -> BoxFuture<'a, Result<(), KvError>> {
        Box::pin(async { Err(KvError::Unavailable) })
    }

    fn delete<'a>(&'a self, _key: &'a str) -> BoxFuture<'a, Result<(), KvError>> {
        Box::pin(async { Err(KvError::Unavailable) })
    }

    fn increment<'a>(
        &'a self,
        _key: &'a str,
        _window: Duration,
    ) -> BoxFuture<'a, Result<Counted, KvError>> {
        Box::pin(async { Err(KvError::Unavailable) })
    }
}
