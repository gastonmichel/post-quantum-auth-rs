-- Gives each pqauth column with a JSON type (STO-4).
-- Parameters: none.
SELECT format('%s.%s', table_name, column_name) AS json_column
FROM information_schema.columns
WHERE table_name LIKE 'pqauth\_%' AND data_type IN ('json', 'jsonb')
