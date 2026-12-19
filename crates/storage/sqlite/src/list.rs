//! A repository function as one list of statements (STO-3, STO-18).
//!
//! A function makes its full list before the first statement runs. A loop over an input of the
//! function is permitted, but a decision on data of the database is not. Such a condition is in
//! the SQL, or it is a guard of the list. A guard has the result that the function gives if the
//! guard is false. Then the list changes no row.
//!
//! The SQLite store runs a list in a transaction. The D1 store runs the same list as one batch.
//! Thus this module has no sqlx type, and it compiles for `wasm32`.

use core::marker::PhantomData;

use pqauth_core::ports::{BoxFuture, MaybeSend, MaybeSync};
use pqauth_core::store::{Committed, StoreError};

/// A value of SQLite: a parameter of a statement, or a column of a row (STO-4).
///
/// The type has no `Debug`, because a value can be a sealed secret or a MAC.
#[derive(Clone, PartialEq)]
pub enum Value {
    /// The null value.
    Null,
    /// An INTEGER.
    Integer(i64),
    /// A TEXT.
    Text(String),
    /// A BLOB.
    Blob(Vec<u8>),
}

impl From<i64> for Value {
    fn from(value: i64) -> Self {
        Self::Integer(value)
    }
}

impl From<String> for Value {
    fn from(value: String) -> Self {
        Self::Text(value)
    }
}

impl From<&str> for Value {
    fn from(value: &str) -> Self {
        Self::Text(value.to_owned())
    }
}

impl From<&[u8]> for Value {
    fn from(value: &[u8]) -> Self {
        Self::Blob(value.to_vec())
    }
}

impl<T: Into<Self>> From<Option<T>> for Value {
    fn from(value: Option<T>) -> Self {
        value.map_or(Self::Null, Into::into)
    }
}

/// A Rust type of a column.
pub trait Column: Sized {
    /// Reads the column. A value of a different type is [`StoreError::InvalidRow`] (STO-2).
    ///
    /// # Errors
    ///
    /// [`StoreError::InvalidRow`] for a value of a different type.
    fn read(value: Value) -> Result<Self, StoreError>;
}

impl Column for i64 {
    fn read(value: Value) -> Result<Self, StoreError> {
        match value {
            Value::Integer(value) => Ok(value),
            _ => Err(StoreError::InvalidRow),
        }
    }
}

impl Column for String {
    fn read(value: Value) -> Result<Self, StoreError> {
        match value {
            Value::Text(value) => Ok(value),
            _ => Err(StoreError::InvalidRow),
        }
    }
}

impl Column for Vec<u8> {
    fn read(value: Value) -> Result<Self, StoreError> {
        match value {
            Value::Blob(value) => Ok(value),
            _ => Err(StoreError::InvalidRow),
        }
    }
}

impl<T: Column> Column for Option<T> {
    fn read(value: Value) -> Result<Self, StoreError> {
        match value {
            Value::Null => Ok(None),
            value => T::read(value).map(Some),
        }
    }
}

/// The columns of one row, as a database gives them.
#[derive(Default)]
pub struct Columns(Vec<(String, Value)>);

impl Columns {
    /// Adds a column. The name can have the type override of sqlx, for example `codes!: i64`.
    /// The override is not a part of the name of the field.
    pub fn add(&mut self, name: &str, value: Value) {
        let name = name.split(['!', '?', ':']).next().unwrap_or_default();
        self.0.push((name.to_owned(), value));
    }

    /// Removes the column `name` and reads it.
    ///
    /// # Errors
    ///
    /// [`StoreError::InvalidRow`] if the row has no such column, or for a value of a different
    /// type.
    pub fn take<T: Column>(&mut self, name: &str) -> Result<T, StoreError> {
        let found = self.0.iter().position(|(column, _)| column == name);
        let (_, value) = self.0.swap_remove(found.ok_or(StoreError::InvalidRow)?);
        T::read(value)
    }
}

/// The row of one statement. The macro [`row!`](crate::list::row) defines the type.
pub trait Row: Sized {
    /// Makes the row from its columns.
    ///
    /// # Errors
    ///
    /// [`StoreError::InvalidRow`] if a column is absent or has a different type.
    fn read(columns: Columns) -> Result<Self, StoreError>;
}

/// Defines the row type of a statement, and its decoder for all the databases.
macro_rules! row {
    ($(#[$attribute:meta])* $visibility:vis $name:ident { $($field:ident: $type:ty),+ $(,)? }) => {
        $(#[$attribute])*
        $visibility struct $name {
            $($field: $type),+
        }

        impl $crate::list::Row for $name {
            fn read(
                mut columns: $crate::list::Columns,
            ) -> Result<Self, pqauth_core::store::StoreError> {
                Ok(Self {
                    $($field: columns.take(stringify!($field))?),+
                })
            }
        }
    };
}
pub(crate) use row;

/// The text of a `.sql` file and its parameters.
pub struct Statement {
    /// The text.
    pub sql: &'static str,
    /// The parameters, in the sequence of the question marks.
    pub values: Vec<Value>,
}

/// A statement that gives rows of the type `R`.
pub struct Query<R> {
    statement: Statement,
    row: PhantomData<fn() -> R>,
}

impl<R> Query<R> {
    /// Makes the query. The code of a store uses the macro [`statement!`](crate::list::statement),
    /// because the macro examines `R`.
    #[must_use]
    pub fn new(statement: Statement) -> Self {
        Self {
            statement,
            row: PhantomData,
        }
    }

    /// Gives the statement to a function that is not a list.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn into_statement(self) -> Statement {
        self.statement
    }
}

/// Makes the statement of a `.sql` file of this crate (STO-17, STO-18).
///
/// - `statement!("sql/a.sql", x)` gives a [`Statement`]. The file must give no rows.
/// - `statement!("sql/a.sql" => R, x)` gives a [`Query`] with rows of the type `R`.
/// - `statement!("sql/a.sql" => exists, x)` gives a [`Statement`] for
///   [`List::must_exist`]. The file must give rows.
///
/// The closure with the macro of sqlx never runs. It is there for the compiler, which examines
/// the SQL text, the count of the parameters and the columns of `R` against the schema.
macro_rules! statement {
    (@make $path:literal, $($value:expr),*) => {
        $crate::list::Statement {
            sql: include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/", $path)),
            values: vec![$($value.into()),*],
        }
    };
    ($path:literal => exists $(, $value:expr)* $(,)?) => {{
        #[cfg(not(target_arch = "wasm32"))]
        let _ = || -> Result<(), pqauth_core::store::StoreError> {
            let _: sqlx::query::Map<'_, sqlx::Sqlite, _, _> = sqlx::query_file!($path, $($value),*);
            Ok(())
        };
        $crate::list::statement!(@make $path, $($value),*)
    }};
    ($path:literal => $row:ident $(, $value:expr)* $(,)?) => {{
        #[cfg(not(target_arch = "wasm32"))]
        let _ = || -> Result<(), pqauth_core::store::StoreError> {
            let _ = sqlx::query_file_as!($row, $path, $($value),*);
            Ok(())
        };
        $crate::list::Query::<$row>::new($crate::list::statement!(@make $path, $($value),*))
    }};
    ($path:literal $(, $value:expr)* $(,)?) => {{
        #[cfg(not(target_arch = "wasm32"))]
        let _ = || -> Result<(), pqauth_core::store::StoreError> {
            let _: sqlx::query::Query<'_, sqlx::Sqlite, _> = sqlx::query_file!($path, $($value),*);
            Ok(())
        };
        $crate::list::statement!(@make $path, $($value),*)
    }};
}
pub(crate) use statement;

/// One step of a list.
pub enum Step<T> {
    /// A write with no guard.
    Write(Statement),
    /// A write that must change one row. If it does not, the function gives the result.
    WriteOne(Statement, Result<T, StoreError>),
    /// A statement that must give a row. If it does not, the function gives the result.
    Exists(Statement, Result<T, StoreError>),
    /// A statement that gives rows for the function. It can also write (`RETURNING`).
    Read(Statement),
}

/// Finds the rows of a read in [`Results`].
pub struct Rows<R> {
    step: usize,
    row: PhantomData<fn() -> R>,
}

/// The statements of one repository function, whose result is `T`.
pub struct List<T> {
    steps: Vec<Step<T>>,
}

impl<T> Default for List<T> {
    fn default() -> Self {
        Self { steps: Vec::new() }
    }
}

impl<T> List<T> {
    /// Adds a write.
    pub fn write(&mut self, statement: Statement) {
        self.steps.push(Step::Write(statement));
    }

    /// Adds a write that must change one row. If it changes a different count of rows, no row of
    /// the list changes, and the function gives `otherwise`.
    ///
    /// The guard is a part of the write. Thus no other statement can be between the two, and the
    /// count is the count of this write.
    pub fn write_one(&mut self, statement: Statement, otherwise: Result<T, StoreError>) {
        self.steps.push(Step::WriteOne(statement, otherwise));
    }

    /// Adds a statement that must give a row. If it gives none, no row of the list changes, and
    /// the function gives `otherwise`.
    pub fn must_exist(&mut self, statement: Statement, otherwise: Result<T, StoreError>) {
        self.steps.push(Step::Exists(statement, otherwise));
    }

    /// Adds a statement whose rows the function reads after the list.
    pub fn read<R: Row>(&mut self, query: Query<R>) -> Rows<R> {
        self.steps.push(Step::Read(query.statement));
        Rows {
            step: self.steps.len() - 1,
            row: PhantomData,
        }
    }

    /// Gives the steps to a store.
    #[must_use]
    pub fn into_steps(self) -> Vec<Step<T>> {
        self.steps
    }

    /// Runs the list. `done` makes the result of the function from the rows. It runs after the
    /// commit.
    ///
    /// # Errors
    ///
    /// The error of a guard, of the database or of `done`.
    pub async fn run<S: ListStore>(
        self,
        store: &S,
        done: impl FnOnce(Results) -> Result<T, StoreError> + MaybeSend,
    ) -> Result<T, StoreError>
    where
        T: MaybeSend,
    {
        match store.run_list(self).await {
            Ok(results) => match results.invalid {
                Some(error) => Err(error),
                None => done(results),
            },
            Err(otherwise) => otherwise,
        }
    }

    /// Runs the list as [`List::run`], but a row that pqauth cannot read does not hide the commit.
    /// `done` makes the result from the readable rows.
    ///
    /// # Errors
    ///
    /// The error of a guard or of the database. It means that the store did not confirm a commit.
    /// For a guard and for an error of a statement, no row changed. If the store loses the answer to
    /// the commit, the error is [`StoreError::Unavailable`], and the result is unknown.
    pub async fn run_committed<S: ListStore>(
        self,
        store: &S,
        done: impl FnOnce(&mut Results) -> T + MaybeSend,
    ) -> Result<Committed<T>, StoreError>
    where
        T: MaybeSend,
    {
        match store.run_list(self).await {
            Ok(mut results) => {
                let value = done(&mut results);
                Ok(Committed::new(value, results.invalid.map_or(Ok(()), Err)))
            }
            Err(otherwise) => otherwise.map(Committed::readable),
        }
    }
}

/// The rows of each step. A step that is not a read has no rows.
#[derive(Default)]
pub struct Results {
    rows: Vec<Vec<Columns>>,
    /// The error of the first row that pqauth cannot read.
    invalid: Option<StoreError>,
}

impl Results {
    /// Adds the rows of the next step.
    pub fn add(&mut self, rows: Vec<Columns>) {
        self.rows.push(rows);
    }

    /// Removes all the rows of `rows` and reads them.
    ///
    /// # Errors
    ///
    /// [`StoreError::InvalidRow`] if a row is not a row of the type `R`.
    pub fn all<R: Row>(&mut self, rows: &Rows<R>) -> Result<Vec<R>, StoreError> {
        let found = self.rows.get_mut(rows.step).ok_or(StoreError::InvalidRow)?;
        core::mem::take(found).into_iter().map(R::read).collect()
    }

    /// Removes all the rows of `rows` and gives the first one, if there is one.
    ///
    /// # Errors
    ///
    /// [`StoreError::InvalidRow`] if a row is not a row of the type `R`.
    pub fn first<R: Row>(&mut self, rows: &Rows<R>) -> Result<Option<R>, StoreError> {
        Ok(self.all(rows)?.into_iter().next())
    }

    /// Gives the value of `read`. For an error, gives `None` and keeps the error, if it is the
    /// first one. The writes of the list are then committed (STO-3).
    pub fn keep<T>(&mut self, read: Result<T, StoreError>) -> Option<T> {
        match read {
            Ok(value) => Some(value),
            Err(error) => {
                self.invalid.get_or_insert(error);
                None
            }
        }
    }

    /// Gives `true` if the results keep the error of a row.
    #[cfg(feature = "two-factor")]
    pub(crate) const fn has_invalid(&self) -> bool {
        self.invalid.is_some()
    }

    /// Removes all the rows of `rows` and gives each row that pqauth can read. It keeps the error
    /// of the first other row, as [`Results::keep`].
    pub(crate) fn readable<R: Row>(&mut self, rows: &Rows<R>) -> Vec<R> {
        let found = self.rows.get_mut(rows.step).map(core::mem::take);
        let found = self.keep(found.ok_or(StoreError::InvalidRow));
        let found = found.unwrap_or_default().into_iter();
        found.filter_map(|row| self.keep(R::read(row))).collect()
    }
}

/// A store that runs a list: all the steps, or none of them.
pub trait ListStore: MaybeSend + MaybeSync {
    /// Runs the steps in their sequence and gives one entry of [`Results`] for each step.
    ///
    /// If a guard is false, the store changes no row and gives the result of the guard. An error
    /// of a statement also changes no row, and it is `Err(Err(error))`. If the store loses the
    /// answer to the commit, the error is [`StoreError::Unavailable`]. After the commit, a row that
    /// pqauth cannot read is not an error of this function. [`Results::keep`] keeps its error.
    fn run_list<'a, T: MaybeSend + 'a>(
        &'a self,
        list: List<T>,
    ) -> BoxFuture<'a, Result<Results, Result<T, StoreError>>>;
}

/// The count of the attempts of a function that reads before its list (STO-3). If the guard of the
/// list is false in each attempt, the function gives [`StoreError::Unavailable`].
pub const ATTEMPTS: u8 = 5;

/// Runs one write that has no guard.
pub(crate) async fn write(store: &impl ListStore, statement: Statement) -> Result<(), StoreError> {
    let mut list = List::default();
    list.write(statement);
    list.run(store, |_| Ok(())).await
}

/// Runs one write. Gives `true` if it changed one row. For a different count, no row changes.
pub(crate) async fn changes_one(
    store: &impl ListStore,
    statement: Statement,
) -> Result<bool, StoreError> {
    let mut list = List::default();
    list.write_one(statement, Ok(false));
    list.run(store, |_| Ok(true)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    row! {
        Sample {
            codes: i64,
            name: Option<String>,
        }
    }

    fn columns(values: &[(&str, Value)]) -> Columns {
        let mut columns = Columns::default();
        for (name, value) in values {
            columns.add(name, value.clone());
        }
        columns
    }

    #[test]
    fn sto_18_a_row_reads_each_column_by_its_name_with_no_override() {
        let row = Sample::read(columns(&[
            ("name?", Value::Null),
            ("codes!: i64", Value::Integer(3)),
        ]));
        let row = row.ok().unwrap();
        assert_eq!((row.codes, row.name), (3, None));
    }

    #[test]
    fn sto_3_the_results_keep_the_first_error_of_two_rows_and_each_readable_row() {
        let mut results = Results::default();
        assert_eq!(results.keep(Ok(1)), Some(1));
        assert_eq!(results.invalid, None);
        assert_eq!(results.keep::<i64>(Err(StoreError::InvalidRow)), None);
        assert_eq!(results.keep::<i64>(Err(StoreError::Unavailable)), None);
        assert_eq!(results.invalid, Some(StoreError::InvalidRow));
        let row = |codes| columns(&[("codes", codes), ("name", Value::Null)]);
        results.add(vec![
            row(Value::Null),
            row(Value::Integer(1)),
            row(Value::Null),
            row(Value::Integer(2)),
        ]);
        let rows = Rows::<Sample> {
            step: 0,
            row: PhantomData,
        };
        let found = results.readable(&rows).into_iter().map(|row| row.codes);
        assert_eq!(found.collect::<Vec<_>>(), [1, 2]);
    }

    #[test]
    fn sto_2_a_column_of_a_different_type_or_an_absent_column_is_an_invalid_row() {
        let text = Value::from("3");
        for columns in [
            columns(&[("codes", text.clone()), ("name", text.clone())]),
            columns(&[("codes", Value::Null), ("name", text)]),
            columns(&[("codes", Value::Integer(3))]),
        ] {
            assert_eq!(Sample::read(columns).err(), Some(StoreError::InvalidRow));
        }
    }
}
