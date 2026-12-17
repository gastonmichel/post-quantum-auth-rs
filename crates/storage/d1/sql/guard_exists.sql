-- A guard of a batch: the statement {query} must give a row (STO-3). The store writes the text
-- of a .sql file in the place of the second mark. See guard_change.sql for json_extract.
-- Parameters: the parameters of the statement, then ? the mark of the guard.
SELECT json_extract('{}', iif(EXISTS (
{query}
), '$', ?)) AS guard
