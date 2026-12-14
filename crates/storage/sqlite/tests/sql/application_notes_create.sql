-- A table of an application for the tests of the purge (STO-14, STO-19, STO-20).
-- owner_id is an owner with CASCADE. created_by is an actor with SET NULL.
CREATE TABLE app_notes (
    id integer PRIMARY KEY,
    owner_id text NOT NULL REFERENCES pqauth_principals (id) ON DELETE CASCADE,
    created_by text REFERENCES pqauth_users (id) ON DELETE SET NULL
)
