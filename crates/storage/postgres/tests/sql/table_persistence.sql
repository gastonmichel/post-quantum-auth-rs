-- The persistence of a table: p for a usual table, u for an UNLOGGED table (STO-8).
-- Parameters: $1 the name of the table.
SELECT relpersistence::text FROM pg_class WHERE relname = $1 AND relkind = 'r'
