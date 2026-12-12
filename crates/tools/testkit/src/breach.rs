//! The breach checker with a fixed list (CRD-7).

use std::sync::Arc;

use pqauth_core::breach::{BreachCheckError, BreachChecker};
use pqauth_core::ports::BoxFuture;
use pqauth_types::Secret;

/// A breach checker with a fixed list of leaked passwords. It uses no network.
#[derive(Debug, Clone, Default)]
pub struct FakeBreachChecker {
    leaked: Arc<Vec<String>>,
    fails: bool,
}

impl FakeBreachChecker {
    /// Makes a checker that finds each password of `leaked`.
    #[must_use]
    pub fn new<'a>(leaked: impl IntoIterator<Item = &'a str>) -> Self {
        Self {
            leaked: Arc::new(leaked.into_iter().map(str::to_owned).collect()),
            fails: false,
        }
    }

    /// Makes a checker that always fails.
    #[must_use]
    pub fn failing() -> Self {
        Self {
            leaked: Arc::default(),
            fails: true,
        }
    }
}

impl BreachChecker for FakeBreachChecker {
    fn is_breached<'a>(
        &'a self,
        password: &'a Secret<String>,
    ) -> BoxFuture<'a, Result<bool, BreachCheckError>> {
        let result = if self.fails {
            Err(BreachCheckError)
        } else {
            Ok(self
                .leaked
                .iter()
                .any(|leaked| leaked == password.expose_secret()))
        };
        Box::pin(async move { result })
    }
}
