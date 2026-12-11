-- Describes the pqauth tables and indexes as sorted lines of text (QA-12).
-- A test compares two databases, and it compares one database with a committed file.
-- Parameters: none.
SELECT type || ' ' || name || ' ' || coalesce(sql, 'automatic') AS line
FROM sqlite_schema
WHERE name LIKE 'pqauth\_%' ESCAPE '\' OR name LIKE 'sqlite\_autoindex\_pqauth\_%' ESCAPE '\'
ORDER BY line
