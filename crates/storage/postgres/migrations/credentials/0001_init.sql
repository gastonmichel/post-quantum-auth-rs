-- The tables of the credentials feature: the password of a user, the flow row of a
-- sign-up that waits for the verification of its address, and the flow row of an email
-- change (CRD-1, CRD-4, CRD-6, CRY-9, STO-12).
-- Each foreign key names its delete action, and each foreign key column has an index
-- (STO-14). The primary key of each table is also the index of its foreign key.

-- The password of a user. The hash is an Argon2id PHC string (CRY-9). pepper_version is
-- the root key version of the pepper, or null without a pepper.
CREATE TABLE pqauth_passwords (
    user_id uuid PRIMARY KEY REFERENCES pqauth_users (id) ON DELETE CASCADE,
    hash text NOT NULL CHECK (hash <> ''),
    pepper_version bigint CHECK (pepper_version >= 0),
    reset_required_at timestamptz,
    updated_at timestamptz NOT NULL
);

-- The flow row of a sign-up (STO-12). The address has no account yet, thus the row has no
-- user. binding_digest is the digest of the secret that binds the sign-up to its browser
-- (CRD-4).
-- newest_for is the lowercase address while the row is the newest sign-up of the address,
-- else null. Its unique constraint lets one row of each address be the newest. Thus of two
-- sign-ups at the same time, one batch fails, and one token stays active (CRD-4, STO-3).
CREATE TABLE pqauth_pending_sign_ups (
    challenge_id uuid PRIMARY KEY REFERENCES pqauth_challenges (id) ON DELETE CASCADE,
    email text NOT NULL,
    email_normalized text NOT NULL,
    name text,
    invitation_digest bytea CHECK (octet_length(invitation_digest) = 32),
    binding_digest bytea NOT NULL CHECK (octet_length(binding_digest) = 32),
    newest_for text UNIQUE
);

-- A new message for an address ends the earlier challenges of that address (CRD-4).
CREATE INDEX pqauth_pending_sign_ups_email_normalized
    ON pqauth_pending_sign_ups (email_normalized);

-- The flow row of an email change (CRD-6, STO-12). Each user has one row, thus the user is
-- the primary key. A new request deletes the row of the user. email is the new address.
-- The row references its two challenges: the link to the new address and the link to the
-- old address. approve_challenge_id is null when the old address was never verified.
-- session_id is the session that asked for the change. The change keeps this session.
CREATE TABLE pqauth_pending_email_changes (
    user_id uuid PRIMARY KEY REFERENCES pqauth_users (id) ON DELETE CASCADE,
    email text NOT NULL,
    email_normalized text NOT NULL,
    verify_challenge_id uuid NOT NULL UNIQUE
        REFERENCES pqauth_challenges (id) ON DELETE CASCADE,
    approve_challenge_id uuid UNIQUE REFERENCES pqauth_challenges (id) ON DELETE CASCADE,
    session_id uuid REFERENCES pqauth_sessions (id) ON DELETE SET NULL
);

CREATE INDEX pqauth_pending_email_changes_session_id
    ON pqauth_pending_email_changes (session_id);
