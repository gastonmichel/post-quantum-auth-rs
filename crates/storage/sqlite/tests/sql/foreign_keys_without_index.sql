-- Gives each foreign key column that is not the first column of an index (STO-14).
-- Parameters: none.
SELECT t.name || '.' || f."from" AS foreign_key
FROM sqlite_schema AS t
JOIN pragma_foreign_key_list(t.name) AS f
WHERE t.type = 'table'
    AND t.name LIKE 'pqauth\_%' ESCAPE '\'
    AND NOT EXISTS (
        SELECT 1
        FROM pragma_index_list(t.name) AS i
        JOIN pragma_index_info(i.name) AS c
        WHERE c.seqno = 0 AND c.name = f."from"
    )
ORDER BY foreign_key
