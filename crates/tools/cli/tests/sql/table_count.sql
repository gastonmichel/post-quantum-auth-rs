-- Counts the tables with one name in the SQLite database (STO-7).
-- Parameters: ? the name of the table.
SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?
