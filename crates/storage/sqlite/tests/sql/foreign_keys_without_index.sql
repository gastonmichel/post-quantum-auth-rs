-- Gives each foreign key column that is not the first column of an index (STO-14).
-- A composite foreign key (STO-20) must have one index whose first columns are the
-- columns of the key, in the same sequence.
-- Parameters: none.
SELECT t.name || '.' || f."from" AS foreign_key
FROM sqlite_schema AS t
JOIN pragma_foreign_key_list(t.name) AS f
WHERE t.type = 'table'
    AND t.name LIKE 'pqauth\_%' ESCAPE '\'
    AND NOT EXISTS (
        SELECT 1
        FROM pragma_index_list(t.name) AS i
        WHERE NOT EXISTS (
            SELECT 1
            FROM pragma_foreign_key_list(t.name) AS k
            WHERE k.id = f.id
                AND NOT EXISTS (
                    SELECT 1
                    FROM pragma_index_info(i.name) AS c
                    WHERE c.seqno = k.seq AND c.name = k."from"
                )
        )
    )
ORDER BY foreign_key
