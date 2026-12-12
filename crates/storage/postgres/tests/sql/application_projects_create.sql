-- A table of an application with the recommended foreign key to the principals
-- (STO-19, STO-20). ON DELETE RESTRICT stops a purge while a row references the owner.
CREATE TABLE app_projects (
    id integer PRIMARY KEY,
    owner_id uuid NOT NULL REFERENCES pqauth_principals (id) ON DELETE RESTRICT
)
