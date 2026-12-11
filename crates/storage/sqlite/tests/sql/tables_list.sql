-- Gives the name of each table of the database (STO-7).
-- Parameters: none.
SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name
