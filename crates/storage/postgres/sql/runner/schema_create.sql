-- Creates the schema of the setting if it does not exist (STO-16). The runner sends this
-- statement, and auth migrate --plan prints it (PLT-3). Postgres takes no parameter in this
-- statement. Thus the runner and the plan put the schema name in double quotes in the place
-- of $1.
-- Parameters: $1 the schema name in double quotes.
CREATE SCHEMA IF NOT EXISTS $1
