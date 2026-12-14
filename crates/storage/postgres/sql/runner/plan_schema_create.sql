-- Creates the schema of the setting if it does not exist, in the text of auth migrate --plan
-- (PLT-3, STO-16). Postgres takes no parameter in this statement. Thus the plan puts the
-- schema name in double quotes in the place of $1.
-- Parameters: $1 the schema name in double quotes.
CREATE SCHEMA IF NOT EXISTS $1
