-- Tells if the schema of the setting exists (STO-16). The runner sends schema_create.sql
-- only when the schema does not exist. Postgres examines the permission to create a schema
-- before IF NOT EXISTS. Thus a role with no such permission can use a schema that exists.
-- Parameters: $1 the schema name.
SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = $1) AS found
