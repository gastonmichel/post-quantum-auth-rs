-- Describes the pqauth tables of one schema as sorted lines of text (QA-12).
-- A test compares two databases, and it compares one database with a committed file.
-- Parameters: $1 the schema.
SELECT line FROM (
    SELECT format(
        'column %s.%s %s %s default %s',
        c.table_name,
        c.column_name,
        c.data_type,
        CASE WHEN c.is_nullable = 'YES' THEN 'null' ELSE 'not null' END,
        coalesce(c.column_default, 'none')
    ) AS line
    FROM information_schema.columns AS c
    WHERE c.table_schema = $1 AND c.table_name LIKE 'pqauth\_%'
    UNION ALL
    SELECT format(
        'constraint %s.%s %s',
        t.relname,
        k.conname,
        replace(pg_get_constraintdef(k.oid), $1 || '.', '')
    )
    FROM pg_constraint AS k
    JOIN pg_class AS t ON t.oid = k.conrelid
    JOIN pg_namespace AS n ON n.oid = t.relnamespace
    -- Postgres 18 also lists NOT NULL constraints. The column lines already show them.
    WHERE n.nspname = $1 AND t.relname LIKE 'pqauth\_%' AND k.contype <> 'n'
    UNION ALL
    SELECT format('index %s', replace(i.indexdef, $1 || '.', ''))
    FROM pg_indexes AS i
    WHERE i.schemaname = $1 AND i.tablename LIKE 'pqauth\_%'
) AS lines
ORDER BY line
