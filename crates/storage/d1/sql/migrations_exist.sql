-- Gives one row if the table pqauth_migrations exists, and no row on a new database (STO-7).
-- Parameters: none.
SELECT name
FROM sqlite_schema
WHERE type = 'table' AND name = 'pqauth_migrations'
