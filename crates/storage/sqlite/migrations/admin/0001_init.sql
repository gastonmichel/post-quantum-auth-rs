-- The tables of the admin feature: the global roles and the bans (ADM-1, ADM-2, STO-11).
-- Each table is STRICT (STO-13).
-- Each foreign key names its delete action, and each foreign key column has an index
-- (STO-14).

-- The global roles of a user, one row for each role (ADM-1, ACC-1). The primary key starts with
-- the column of the foreign key. Thus it is also its index.
CREATE TABLE pqauth_global_roles (
    user_id TEXT NOT NULL REFERENCES pqauth_users (id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role <> ''),
    PRIMARY KEY (user_id, role)
) STRICT;

-- The filter for a role uses it.
CREATE INDEX pqauth_global_roles_role ON pqauth_global_roles (role, user_id);

-- The ban of a user (ADM-2). A ban with an end time does not operate from that time. banned_by is
-- null for a ban of the application, and after the purge of the administrator.
CREATE TABLE pqauth_bans (
    user_id TEXT PRIMARY KEY REFERENCES pqauth_users (id) ON DELETE CASCADE,
    reason TEXT NOT NULL CHECK (reason <> ''),
    banned_by TEXT REFERENCES pqauth_users (id) ON DELETE SET NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER CHECK (expires_at > created_at)
) STRICT;

CREATE INDEX pqauth_bans_banned_by ON pqauth_bans (banned_by);
