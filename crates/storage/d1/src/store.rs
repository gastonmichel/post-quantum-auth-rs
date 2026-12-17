//! The D1 store (STO-2).

use worker::D1Database;

/// The repository traits on D1 (STO-2).
#[derive(Debug)]
pub struct D1Store {
    #[cfg_attr(
        not(feature = "two-factor"),
        expect(dead_code, reason = "no feature uses it")
    )]
    pub(crate) db: D1Database,
}

impl D1Store {
    /// Makes a store on the binding `db`.
    #[must_use]
    pub fn new(db: D1Database) -> Self {
        Self { db }
    }
}
