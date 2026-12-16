-- The tables of the admin feature: the global roles and the bans (ADM-1, ADM-2, STO-11).
-- Each foreign key names its delete action, and each foreign key column has an index
-- (STO-14).

-- The global roles of a user, one row for each role (ADM-1, ACC-1). The primary key starts with
-- the column of the foreign key. Thus it is also its index.
CREATE TABLE pqauth_global_roles (
    user_id uuid NOT NULL REFERENCES pqauth_users (id) ON DELETE CASCADE,
    role text NOT NULL CHECK (role <> ''),
    PRIMARY KEY (user_id, role)
);

-- The filter for a role uses it.
CREATE INDEX pqauth_global_roles_role ON pqauth_global_roles (role, user_id);

-- The ban of a user (ADM-2). A ban with an end time does not operate from that time. banned_by is
-- null for a ban of the application, and after the purge of the administrator.
CREATE TABLE pqauth_bans (
    user_id uuid PRIMARY KEY REFERENCES pqauth_users (id) ON DELETE CASCADE,
    reason text NOT NULL CHECK (reason <> ''),
    banned_by uuid REFERENCES pqauth_users (id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz CHECK (expires_at > created_at)
);

CREATE INDEX pqauth_bans_banned_by ON pqauth_bans (banned_by);
