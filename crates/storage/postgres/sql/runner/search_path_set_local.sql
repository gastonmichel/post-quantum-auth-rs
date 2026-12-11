-- Sets the search path only for the current transaction, as SET LOCAL does (STO-16).
-- Parameters: $1 the search path, with the schema name in double quotes.
SELECT set_config('search_path', $1, true)
