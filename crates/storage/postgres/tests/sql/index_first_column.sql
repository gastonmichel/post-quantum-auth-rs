-- Gives each index of a table whose first column is the given column (STO-8, STO-14).
-- Parameters: $1 the name of the table, $2 the name of the column.
SELECT i.relname::text AS index_name
FROM pg_index AS x
JOIN pg_class AS t ON t.oid = x.indrelid
JOIN pg_class AS i ON i.oid = x.indexrelid
JOIN pg_attribute AS a ON a.attrelid = t.oid AND a.attnum = x.indkey[0]
WHERE t.relname = $1 AND a.attname = $2
ORDER BY index_name
