//! The `KeyValue` port on the Durable Object (STO-8).

use core::time::Duration;
use std::sync::Arc;

use pqauth_core::ports::{BoxFuture, Clock, Counted, Entropy, KeyValue, KvError};
use pqauth_store_sql::counters::{CounterDriver, SqlKeyValue};
use serde_json::{Value as Json, json};
use worker::wasm_bindgen::JsValue;
use worker::{Method, ObjectNamespace, Request, RequestInit};

use crate::object::bytes;

/// The name of the one object of an application.
const OBJECT: &str = "pqauth";

/// The `KeyValue` port on one Durable Object of the class [`CounterObject`](crate::CounterObject)
/// (STO-8).
///
/// Each operation of the port is one request to the object. About 1 of 100 writes also sends a
/// second request, which deletes a maximum of 100 expired rows. The time comes from the clock port.
///
/// If the object does not answer correctly, the error is [`KvError::Unavailable`]. The kernel then
/// uses its local counters. The store does not send a command again, because the object can already
/// have the increment.
pub struct WorkersKeyValue(SqlKeyValue<Object>);

impl WorkersKeyValue {
    /// Makes the store on the binding `namespace`. All the keys are in one object.
    ///
    /// The store reads the time from `clock`. It uses `entropy` to select the writes that also
    /// delete expired rows.
    #[must_use]
    pub fn new(
        namespace: ObjectNamespace,
        clock: Arc<dyn Clock>,
        entropy: Arc<dyn Entropy>,
    ) -> Self {
        Self::on(namespace, OBJECT, clock, entropy)
    }

    /// Makes the store on the object `name`. Only a test uses it, because each test has its own
    /// object. The cargo feature `test-support` adds it. Do not enable this feature in an
    /// application.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    #[must_use]
    pub fn with_object(
        namespace: ObjectNamespace,
        name: &str,
        clock: Arc<dyn Clock>,
        entropy: Arc<dyn Entropy>,
    ) -> Self {
        Self::on(namespace, name, clock, entropy)
    }

    fn on(
        namespace: ObjectNamespace,
        name: &str,
        clock: Arc<dyn Clock>,
        entropy: Arc<dyn Entropy>,
    ) -> Self {
        let name = name.to_owned();
        Self(SqlKeyValue::new(Object { namespace, name }, clock, entropy))
    }
}

/// Gives the count of the rows of the object `name`, also the expired rows. Only a test uses it.
///
/// # Errors
///
/// [`KvError::Unavailable`] if the object does not answer correctly.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub async fn counter_rows(namespace: ObjectNamespace, name: &str) -> Result<u64, KvError> {
    let name = name.to_owned();
    let object = Object { namespace, name };
    let count = object.send(&json!({"command": "count"})).await?;
    count.as_u64().ok_or(KvError::Unavailable)
}

impl KeyValue for WorkersKeyValue {
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, KvError>> {
        self.0.get(key)
    }

    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        ttl: Duration,
    ) -> BoxFuture<'a, Result<(), KvError>> {
        self.0.set(key, value, ttl)
    }

    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), KvError>> {
        self.0.delete(key)
    }

    fn increment<'a>(
        &'a self,
        key: &'a str,
        window: Duration,
    ) -> BoxFuture<'a, Result<Counted, KvError>> {
        self.0.increment(key, window)
    }
}

/// Sends the commands to one object.
struct Object {
    namespace: ObjectNamespace,
    name: String,
}

impl Object {
    /// Sends one command and gives the answer. Each error makes the store not available.
    async fn send(&self, command: &Json) -> Result<Json, KvError> {
        let answer = self.fetch(command).await;
        answer.ok().flatten().ok_or(KvError::Unavailable)
    }

    /// Gives `None` if the object refused the command, or if its answer is not JSON.
    async fn fetch(&self, command: &Json) -> worker::Result<Option<Json>> {
        let mut init = RequestInit::new();
        init.with_method(Method::Post);
        init.with_body(Some(JsValue::from_str(&command.to_string())));
        // The object does not read the URL, but a request must have one.
        let request = Request::new_with_init("http://pqauth/", &init)?;
        // After an error, a stub can stay unusable. Thus each command has a new stub.
        let stub = self.namespace.get_by_name(&self.name)?;
        let mut response = stub.fetch_with_request(request).await?;
        let body = response.text().await?;
        if response.status_code() != 200 {
            return Ok(None);
        }
        Ok(serde_json::from_str(&body).ok())
    }
}

impl CounterDriver for Object {
    fn increment<'a>(
        &'a self,
        key: &'a str,
        now: i64,
        window_end: i64,
    ) -> BoxFuture<'a, Result<(i64, i64), KvError>> {
        Box::pin(async move {
            let command =
                json!({"command": "increment", "key": key, "now": now, "window_end": window_end});
            let answer = self.send(&command).await?;
            let number = |index: usize| answer.get(index)?.as_i64();
            number(0).zip(number(1)).ok_or(KvError::Unavailable)
        })
    }

    fn get<'a>(
        &'a self,
        key: &'a str,
        now: i64,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, KvError>> {
        Box::pin(async move {
            let command = json!({"command": "get", "key": key, "now": now});
            match self.send(&command).await? {
                Json::Null => Ok(None),
                value => bytes(&value).map(Some).ok_or(KvError::Unavailable),
            }
        })
    }

    fn set<'a>(
        &'a self,
        key: &'a str,
        value: &'a [u8],
        expires_at: i64,
    ) -> BoxFuture<'a, Result<(), KvError>> {
        Box::pin(async move {
            let command =
                json!({"command": "set", "key": key, "value": value, "expires_at": expires_at});
            self.send(&command).await.map(drop)
        })
    }

    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), KvError>> {
        Box::pin(async move {
            let command = json!({"command": "delete", "key": key});
            self.send(&command).await.map(drop)
        })
    }

    fn delete_expired(&self, now: i64, limit: i64) -> BoxFuture<'_, Result<(), KvError>> {
        Box::pin(async move {
            let command = json!({"command": "delete_expired", "now": now, "limit": limit});
            self.send(&command).await.map(drop)
        })
    }
}
