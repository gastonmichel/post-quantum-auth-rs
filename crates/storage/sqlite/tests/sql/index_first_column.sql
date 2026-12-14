-- Gives each index of a table whose first column is the given column (STO-8, STO-14).
-- Parameters: ? the name of the table, ? the name of the column.
SELECT i.name AS index_name
FROM pragma_index_list(?) AS i
WHERE (SELECT c.name FROM pragma_index_info(i.name) AS c WHERE c.seqno = 0) = ?
ORDER BY index_name
