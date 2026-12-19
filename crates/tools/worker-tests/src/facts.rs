//! What D1 does with types, limits, constraints and batches (STO-3, STO-13, STO-14, STO-18).

use serde_json::json;
use worker::js_sys::{Array, Uint8Array};
use worker::wasm_bindgen::JsValue;

use crate::check::{Check, contains, equal};
use crate::database::{Batch, Value, count, query, query_raw, refused};
use crate::serve::Context;

/// The first integer that a JavaScript number cannot hold: 2^53 + 1.
const ABOVE_53_BITS: &str = "9007199254740993";

const TABLE: &str =
    "CREATE TABLE t (id INTEGER PRIMARY KEY, n INTEGER, s TEXT, b BLOB, r REAL) STRICT";

const PARENT: &str = "CREATE TABLE parent (id TEXT PRIMARY KEY, n INTEGER UNIQUE) STRICT";

const CHILD: &str = "CREATE TABLE child (
    id TEXT PRIMARY KEY,
    parent TEXT NOT NULL REFERENCES parent (id) ON DELETE CASCADE,
    n INTEGER CHECK (n < 5),
    m INTEGER CONSTRAINT child_m_small CHECK (m < 5)
) STRICT";

const KEEPER: &str =
    "CREATE TABLE keeper (parent TEXT NOT NULL REFERENCES parent (id) ON DELETE RESTRICT) STRICT";

/// Makes the two parents `a` and `b`. The parent `a` has two children, and `b` has a keeper.
pub(crate) async fn family(context: &Context) -> Check {
    for sql in [
        PARENT,
        CHILD,
        KEEPER,
        "INSERT INTO parent VALUES ('a', 1), ('b', 2)",
        "INSERT INTO child VALUES ('c', 'a', 1, 1), ('d', 'a', 2, 2)",
        "INSERT INTO keeper VALUES ('b')",
    ] {
        query(&context.db, sql, []).await?;
    }
    Ok(())
}

pub(crate) async fn sto_13_d1_accepts_a_strict_table(context: Context) -> Check {
    query(&context.db, TABLE, []).await?;
    equal(&count(&context.db, "t").await?, &0)
}

pub(crate) async fn sto_13_a_strict_table_refuses_an_incorrect_type(context: Context) -> Check {
    let db = &context.db;
    query(db, TABLE, []).await?;
    let text = refused(db, "INSERT INTO t (n) VALUES (?)", ["abc".into()]).await?;
    contains(&text, "cannot store TEXT value in INTEGER column t.n")?;
    contains(&text, "SQLITE_CONSTRAINT_DATATYPE")?;
    let blob = refused(
        db,
        "INSERT INTO t (n) VALUES (?)",
        [[1_u8].as_slice().into()],
    )
    .await?;
    contains(&blob, "cannot store BLOB value in INTEGER column t.n")?;
    let half = query_raw(db, "INSERT INTO t (n) VALUES (?)", &[1.5.into()]).await;
    contains(
        &format!("{half:?}"),
        "cannot store REAL value in INTEGER column t.n",
    )?;
    equal(&count(db, "t").await?, &0)
}

pub(crate) async fn sto_13_a_boolean_is_the_integer_0_or_1(context: Context) -> Check {
    let db = &context.db;
    query(db, TABLE, []).await?;
    let sql = "INSERT INTO t (n) VALUES (?), (?) RETURNING n, typeof(n) AS type";
    let rows = query_raw(db, sql, &[true.into(), false.into()]).await?;
    let expected = vec![
        json!({"n": 1, "type": "integer"}),
        json!({"n": 0, "type": "integer"}),
    ];
    equal(&rows, &expected)
}

pub(crate) async fn sto_13_d1_refuses_the_value_undefined(context: Context) -> Check {
    let found = query_raw(&context.db, "SELECT ? AS n", &[JsValue::UNDEFINED]).await;
    contains(&format!("{found:?}"), "Type 'undefined' not supported")?;
    let rows = query(&context.db, "SELECT ? AS n", [Value::Null]).await?;
    equal(&rows, &vec![json!({"n": null})])
}

pub(crate) async fn sto_13_a_statement_has_a_maximum_of_100_parameters(context: Context) -> Check {
    let sql = |count: usize| format!("SELECT 1 AS n WHERE 1 IN ({})", vec!["?"; count].join(", "));
    let full = query(&context.db, &sql(100), [const { Value::Integer(1) }; 100]).await?;
    equal(&full, &vec![json!({"n": 1})])?;
    let text = refused(&context.db, &sql(101), [const { Value::Integer(1) }; 101]).await?;
    contains(&text, "too many SQL variables")
}

pub(crate) async fn sto_13_an_integer_up_to_2_53_is_exact_in_the_two_directions(
    context: Context,
) -> Check {
    let db = &context.db;
    query(db, TABLE, []).await?;
    for value in [9_007_199_254_740_991_i64, -9_007_199_254_740_991] {
        let sql = "INSERT INTO t (n) VALUES (?) RETURNING n, CAST(n AS TEXT) AS text";
        let rows = query(db, sql, [value.into()]).await?;
        equal(&rows, &vec![json!({"n": value, "text": value.to_string()})])?;
    }
    Ok(())
}

pub(crate) async fn sto_13_d1_refuses_a_bigint_parameter(context: Context) -> Check {
    let value = JsValue::from(9_007_199_254_740_993_i64);
    let found = query_raw(&context.db, "SELECT ? AS n", &[value]).await;
    contains(&format!("{found:?}"), "Type 'bigint' not supported")
}

pub(crate) async fn sto_13_an_integer_above_2_53_changes_on_a_read_with_no_error(
    context: Context,
) -> Check {
    let sql = format!("SELECT {ABOVE_53_BITS} AS n");
    let rows = query(&context.db, &sql, []).await?;
    let found = rows.first().and_then(|row| row.get("n")?.as_f64());
    equal(&found, &Some(9_007_199_254_740_992.0))
}

pub(crate) async fn sto_13_an_integer_above_2_53_is_exact_as_text(context: Context) -> Check {
    let db = &context.db;
    query(db, TABLE, []).await?;
    let sql = "INSERT INTO t (n) VALUES (CAST(? AS INTEGER))
        RETURNING typeof(n) AS type, CAST(n AS TEXT) AS n";
    let rows = query(db, sql, [ABOVE_53_BITS.into()]).await?;
    equal(&rows, &vec![json!({"n": ABOVE_53_BITS, "type": "integer"})])
}

pub(crate) async fn sto_13_the_smallest_integer_in_the_sql_is_an_integer(
    context: Context,
) -> Check {
    let sql = "SELECT typeof(n) AS type, CAST(n AS TEXT) AS n
        FROM (SELECT coalesce(?, -9223372036854775808) AS n)";
    let rows = query(&context.db, sql, [Value::Null]).await?;
    let smallest = i64::MIN.to_string();
    equal(&rows, &vec![json!({"n": smallest, "type": "integer"})])
}

pub(crate) async fn sto_13_a_blob_comes_back_as_an_array_of_numbers(context: Context) -> Check {
    let db = &context.db;
    query(db, TABLE, []).await?;
    let bytes = [0_u8, 127, 128, 255];
    let sql = "INSERT INTO t (b) VALUES (?) RETURNING b, typeof(b) AS type";
    let rows = query(db, sql, [bytes.as_slice().into()]).await?;
    equal(&rows, &vec![json!({"b": bytes, "type": "blob"})])?;
    let empty = query(db, sql, [Value::Blob(Vec::new())]).await?;
    equal(&empty, &vec![json!({"b": [], "type": "blob"})])
}

pub(crate) async fn sto_13_a_blob_binds_from_three_javascript_types(context: Context) -> Check {
    let bytes = Uint8Array::from([0_u8, 255].as_slice());
    let numbers: Array = [0, 255].into_iter().map(JsValue::from).collect();
    for value in [JsValue::from(bytes.buffer()), bytes.into(), numbers.into()] {
        let sql = "SELECT typeof(?1) AS type, hex(?1) AS hex";
        let rows = query_raw(&context.db, sql, &[value]).await?;
        equal(&rows, &vec![json!({"type": "blob", "hex": "00FF"})])?;
    }
    Ok(())
}

pub(crate) async fn sto_14_foreign_keys_are_on_and_stay_on(context: Context) -> Check {
    let on = vec![json!({"foreign_keys": 1})];
    equal(&query(&context.db, "PRAGMA foreign_keys", []).await?, &on)?;
    query(&context.db, "PRAGMA foreign_keys = OFF", []).await?;
    equal(&query(&context.db, "PRAGMA foreign_keys", []).await?, &on)
}

pub(crate) async fn sto_14_a_cascade_deletes_the_children(context: Context) -> Check {
    family(&context).await?;
    query(&context.db, "DELETE FROM parent WHERE id = 'a'", []).await?;
    equal(&count(&context.db, "child").await?, &0)
}

pub(crate) async fn sto_13_returning_gives_the_changed_rows(context: Context) -> Check {
    family(&context).await?;
    let sql = "UPDATE child SET n = n + 1 WHERE parent = 'a' RETURNING id, n";
    let rows = query(&context.db, sql, []).await?;
    equal(
        &rows,
        &vec![json!({"id": "c", "n": 2}), json!({"id": "d", "n": 3})],
    )
}

pub(crate) async fn sto_13_a_batch_gives_the_count_of_each_statement(context: Context) -> Check {
    family(&context).await?;
    let mut batch = Batch::default();
    batch.add("INSERT INTO parent VALUES ('e', 5), ('f', 6)", []);
    batch.add("UPDATE parent SET n = 7 WHERE id = 'none'", []);
    batch.add("SELECT id FROM parent", []);
    batch.add("DELETE FROM parent WHERE id = 'f' RETURNING id", []);
    let results = batch.run(&context.db).await?;
    let counts: Check<Vec<usize>> = (0..4).map(|index| results.changes(index)).collect();
    equal(&counts?, &vec![2, 0, 0, 1])
}

/// The count of sqlx does not contain the rows of a cascade. The count of D1 contains them.
pub(crate) async fn sto_13_the_count_of_d1_contains_the_rows_of_a_cascade(
    context: Context,
) -> Check {
    family(&context).await?;
    let mut batch = Batch::default();
    let delete = batch.add("DELETE FROM parent WHERE id = 'a'", []);
    let changes = batch.add("SELECT changes() AS n", []);
    let results = batch.run(&context.db).await?;
    // The output has the values, because the real service can be different.
    context.note(format!(
        "after a cascade, the count of D1 is {:?} and the row of changes() is {:?}",
        results.changes(delete),
        results.rows(changes),
    ));
    equal(&results.changes(delete)?, &3)?;
    equal(&results.rows(changes)?, &vec![json!({"n": 1})])
}

pub(crate) async fn sto_3_a_constraint_error_rolls_the_full_batch_back(context: Context) -> Check {
    family(&context).await?;
    let mut batch = Batch::default();
    batch.add("INSERT INTO parent VALUES ('first', 10)", []);
    batch.add("INSERT INTO parent VALUES ('a', 11)", []);
    batch.add("INSERT INTO parent VALUES ('last', 12)", []);
    let Err(error) = batch.run(&context.db).await else {
        return Err("D1 accepted the batch".to_owned());
    };
    contains(&error, "UNIQUE constraint failed: parent.id")?;
    equal(&count(&context.db, "parent").await?, &2)
}

pub(crate) async fn sto_3_a_batch_also_rolls_a_create_table_back(context: Context) -> Check {
    let mut batch = Batch::default();
    batch.add(PARENT, []);
    batch.add("INSERT INTO none VALUES (1)", []);
    let Err(error) = batch.run(&context.db).await else {
        return Err("D1 accepted the batch".to_owned());
    };
    contains(&error, "no such table: none")?;
    let text = refused(&context.db, "SELECT id FROM parent", []).await?;
    contains(&text, "no such table: parent")
}

pub(crate) async fn sto_13_the_error_names_the_constraint_but_not_the_statement(
    context: Context,
) -> Check {
    family(&context).await?;
    for (sql, expected) in [
        (
            "INSERT INTO parent VALUES ('e', 1)",
            "UNIQUE constraint failed: parent.n: SQLITE_CONSTRAINT \
             (extended: SQLITE_CONSTRAINT_UNIQUE)",
        ),
        (
            "INSERT INTO parent VALUES ('a', 9)",
            "UNIQUE constraint failed: parent.id: SQLITE_CONSTRAINT \
             (extended: SQLITE_CONSTRAINT_PRIMARYKEY)",
        ),
        (
            "INSERT INTO child VALUES ('e', NULL, 1, 1)",
            "NOT NULL constraint failed: child.parent: SQLITE_CONSTRAINT \
             (extended: SQLITE_CONSTRAINT_NOTNULL)",
        ),
        (
            "INSERT INTO child VALUES ('e', 'a', 9, 1)",
            "CHECK constraint failed: n < 5: SQLITE_CONSTRAINT \
             (extended: SQLITE_CONSTRAINT_CHECK)",
        ),
        (
            "INSERT INTO child VALUES ('e', 'a', 1, 9)",
            "CHECK constraint failed: child_m_small: SQLITE_CONSTRAINT \
             (extended: SQLITE_CONSTRAINT_CHECK)",
        ),
        // The error of a foreign key has no name of a table or of a column.
        (
            "INSERT INTO child VALUES ('e', 'none', 1, 1)",
            "FOREIGN KEY constraint failed: SQLITE_CONSTRAINT \
             (extended: SQLITE_CONSTRAINT_FOREIGNKEY)",
        ),
        (
            "DELETE FROM parent WHERE id = 'b'",
            "FOREIGN KEY constraint failed: SQLITE_CONSTRAINT \
             (extended: SQLITE_CONSTRAINT_TRIGGER)",
        ),
    ] {
        let mut batch = Batch::default();
        batch.add("SELECT 1", []);
        batch.add(sql, []);
        match batch.run(&context.db).await {
            Ok(_) => return Err(format!("D1 accepted {sql:?}")),
            Err(error) => equal(&error.as_str(), &expected)?,
        }
    }
    Ok(())
}

/// This is the local runtime. The limits of the service are open (STO-13).
pub(crate) async fn sto_13_the_local_runtime_accepts_a_batch_of_5000_statements(
    context: Context,
) -> Check {
    let mut batch = Batch::default();
    for _ in 0..5000 {
        batch.add("SELECT 1 AS n", []);
    }
    equal(&batch.run(&context.db).await?.count(), &5000)
}

pub(crate) async fn sto_13_d1_refuses_an_empty_batch(context: Context) -> Check {
    match Batch::default().run(&context.db).await {
        Ok(_) => Err("D1 accepted the batch".to_owned()),
        Err(error) => contains(&error, "No SQL statements detected"),
    }
}

pub(crate) async fn sto_3_d1_refuses_an_interactive_transaction(context: Context) -> Check {
    for sql in ["BEGIN IMMEDIATE", "SAVEPOINT one"] {
        let text = refused(&context.db, sql, []).await?;
        contains(&text, "please use the state.storage.transaction()")?;
    }
    Ok(())
}

/// The macros of sqlx use aliases such as `"last!: i64"`. D1 gives the alias as the key.
pub(crate) async fn sto_18_a_row_of_a_batch_has_the_alias_as_its_key(context: Context) -> Check {
    let rows = query(
        &context.db,
        "SELECT 1 AS \"last!: i64\", NULL AS \"scope?\"",
        [],
    )
    .await?;
    equal(&rows, &vec![json!({"last!: i64": 1, "scope?": null})])
}

pub(crate) async fn sto_18_a_row_of_a_batch_loses_a_column_with_a_repeated_name(
    context: Context,
) -> Check {
    let rows = query(&context.db, "SELECT 1 AS id, 2 AS id", []).await?;
    equal(&rows, &vec![json!({"id": 2})])
}
