-- The kernel tables: principals, users, sessions and their methods, challenges, pending sign-ins
-- and known devices (STO-4, STO-11, STO-12, STO-13, STO-14, STO-19, STO-20).
-- Each table is STRICT (STO-13). An identifier is TEXT in the lowercase UUID form, a
-- time is INTEGER Unix microseconds, a digest is BLOB, and a boolean is INTEGER 0 or 1
-- (STO-4). A closed set of values is TEXT with a CHECK constraint (STO-13). Each foreign
-- key names its delete action, and each foreign key column has an index (STO-14).

-- The owners of data (STO-20). The kernel does not list the kinds. Each kind has its own
-- table, with the identifier of its principal and a composite foreign key to (id, kind).
-- The soft delete is on this table (STO-19).
CREATE TABLE pqauth_principals (
    id TEXT PRIMARY KEY CHECK (length(id) = 36),
    kind TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    deleted_at INTEGER,
    UNIQUE (id, kind)
) STRICT;

-- The deleted principals, for the purge of the maintenance call (STO-9, STO-19). Most
-- principals are not deleted. Thus the index holds only the deleted rows.
CREATE INDEX pqauth_principals_deleted ON pqauth_principals (id) WHERE deleted_at IS NOT NULL;

CREATE TABLE pqauth_users (
    id TEXT PRIMARY KEY CHECK (length(id) = 36),
    kind TEXT NOT NULL CHECK (kind = 'user'),
    email TEXT,
    email_normalized TEXT UNIQUE,
    email_verified_at INTEGER,
    name TEXT,
    image_url TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    FOREIGN KEY (id, kind) REFERENCES pqauth_principals (id, kind) ON DELETE CASCADE
) STRICT;

-- The index of the composite foreign key (STO-14, STO-20).
CREATE INDEX pqauth_users_id_kind ON pqauth_users (id, kind);

CREATE TABLE pqauth_sessions (
    id TEXT PRIMARY KEY CHECK (length(id) = 36),
    user_id TEXT NOT NULL REFERENCES pqauth_users (id) ON DELETE CASCADE,
    token_digest BLOB NOT NULL UNIQUE CHECK (length(token_digest) = 32),
    created_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    idle_expires_at INTEGER NOT NULL,
    absolute_expires_at INTEGER NOT NULL,
    authenticated_at INTEGER NOT NULL,
    assurance INTEGER NOT NULL CHECK (assurance IN (1, 2)),
    fresh_assurance INTEGER NOT NULL CHECK (fresh_assurance IN (1, 2)),
    classical INTEGER NOT NULL CHECK (classical IN (0, 1)),
    persistent INTEGER NOT NULL CHECK (persistent IN (0, 1)),
    ip TEXT,
    user_agent TEXT
) STRICT;

CREATE INDEX pqauth_sessions_user_id ON pqauth_sessions (user_id);

-- The primary key starts with session_id. Thus it is also the index of the foreign key.
CREATE TABLE pqauth_session_methods (
    session_id TEXT NOT NULL REFERENCES pqauth_sessions (id) ON DELETE CASCADE,
    method TEXT NOT NULL CHECK (
        method IN (
            'password', 'totp', 'recovery_code', 'email_code', 'email_link', 'provider', 'handoff',
            'passkey'
        )
    ),
    strength TEXT NOT NULL CHECK (strength IN ('symmetric', 'post_quantum', 'classical')),
    at INTEGER NOT NULL,
    PRIMARY KEY (session_id, method)
) STRICT;

CREATE TABLE pqauth_challenges (
    id TEXT PRIMARY KEY CHECK (length(id) = 36),
    purpose TEXT NOT NULL CHECK (
        purpose IN (
            'sign_in_pending', 'device_confirmation', 'password_reset', 'email_verification',
            'email_sign_in', 'email_change_verify', 'email_change_approve', 'oauth_state',
            'handoff', 'step_up', 'oauth_authorization_request', 'oauth_authorization_code',
            'oauth_logout_request', 'passkey_registration', 'passkey_sign_in',
            'passkey_second_factor', 'passkey_step_up', 'passkey_sign_up', 'id_token_sign_in'
        )
    ),
    user_id TEXT REFERENCES pqauth_users (id) ON DELETE CASCADE,
    subject_digest BLOB,
    secret_digest BLOB UNIQUE,
    code_mac BLOB,
    attempts INTEGER NOT NULL CHECK (attempts >= 0),
    max_attempts INTEGER NOT NULL CHECK (max_attempts >= 0),
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER,
    denied_after_sign_in INTEGER CHECK (denied_after_sign_in IN (0, 1)),
    -- 1 when a factor of the user changed after the sign-in started (TFA-5). The sign-in
    -- can then set no "skip second factor until" time.
    skip_refused INTEGER NOT NULL DEFAULT 0 CHECK (skip_refused IN (0, 1)),
    created_at INTEGER NOT NULL
) STRICT;

CREATE INDEX pqauth_challenges_user_id ON pqauth_challenges (user_id);
CREATE INDEX pqauth_challenges_subject_digest ON pqauth_challenges (subject_digest);

CREATE TABLE pqauth_devices (
    id TEXT PRIMARY KEY CHECK (length(id) = 36),
    user_id TEXT NOT NULL REFERENCES pqauth_users (id) ON DELETE CASCADE,
    token_digest BLOB NOT NULL UNIQUE CHECK (length(token_digest) = 32),
    label TEXT,
    ip TEXT,
    created_at INTEGER NOT NULL,
    last_used_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    skip_second_factor_until INTEGER
) STRICT;

CREATE INDEX pqauth_devices_user_id ON pqauth_devices (user_id);

-- The flow row of a pending sign-in (STO-12). A deleted known device also deletes the
-- pending sign-in. Then the sign-in starts again, which is the safe direction.
CREATE TABLE pqauth_pending_sign_ins (
    challenge_id TEXT PRIMARY KEY REFERENCES pqauth_challenges (id) ON DELETE CASCADE,
    first_method TEXT NOT NULL CHECK (
        first_method IN (
            'password', 'totp', 'recovery_code', 'email_code', 'email_link', 'provider', 'passkey'
        )
    ),
    first_strength TEXT NOT NULL CHECK (
        first_strength IN ('symmetric', 'post_quantum', 'classical')
    ),
    first_at INTEGER NOT NULL,
    persistent INTEGER NOT NULL CHECK (persistent IN (0, 1)),
    known_device_id TEXT REFERENCES pqauth_devices (id) ON DELETE CASCADE,
    -- The identity at the provider that the sign-in used (SES-12). It has no foreign key,
    -- because its table belongs to a feature (STO-14).
    identity_id TEXT,
    binding_digest BLOB NOT NULL CHECK (length(binding_digest) = 32),
    -- The factor kinds that can answer the challenge, in a fixed sequence (TFA-1).
    factors TEXT NOT NULL CHECK (factors <> '')
) STRICT;

CREATE INDEX pqauth_pending_sign_ins_known_device_id ON pqauth_pending_sign_ins (known_device_id);
