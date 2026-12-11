-- Gives each pqauth table that is not STRICT (STO-13).
-- Parameters: none.
SELECT name
FROM pragma_table_list
WHERE name LIKE 'pqauth\_%' ESCAPE '\' AND strict = 0
ORDER BY name
