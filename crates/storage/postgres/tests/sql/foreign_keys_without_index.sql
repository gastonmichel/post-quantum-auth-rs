-- Gives each foreign key whose columns are not the first columns of an index (STO-14).
-- Parameters: none.
SELECT format('%s.%s', t.relname, k.conname) AS foreign_key
FROM pg_constraint AS k
JOIN pg_class AS t ON t.oid = k.conrelid
WHERE k.contype = 'f'
    AND t.relname LIKE 'pqauth\_%'
    AND NOT EXISTS (
        SELECT 1
        FROM pg_index AS i
        WHERE i.indrelid = k.conrelid
            AND (i.indkey::int2[])[0:cardinality(k.conkey) - 1] = k.conkey
    )
ORDER BY foreign_key
