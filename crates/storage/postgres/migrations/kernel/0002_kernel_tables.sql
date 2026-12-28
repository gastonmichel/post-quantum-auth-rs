-- The kernel tables: principals, users, sessions and their methods, challenges, pending sign-ins
-- and known devices (STO-4, STO-11, STO-12, STO-13, STO-14, STO-19, STO-20).
-- Each column has the native type of Postgres (STO-4). A closed set of values is text
-- with a CHECK constraint (STO-13). Each foreign key names its delete action, and each
-- foreign key column has an index (STO-14).

-- The owners of data (STO-20). The kernel does not list the kinds. Each kind has its own
-- table, with the identifier of its principal and a composite foreign key to (id, kind).
-- The soft delete is on this table (STO-19).
CREATE TABLE pqauth_principals (
    id uuid PRIMARY KEY,
    kind text NOT NULL,
    created_at timestamptz NOT NULL,
    deleted_at timestamptz,
    UNIQUE (id, kind)
);

-- The deleted principals, for the purge of the maintenance call (STO-9, STO-19). Most
-- principals are not deleted. Thus the index holds only the deleted rows.
CREATE INDEX pqauth_principals_deleted ON pqauth_principals (id) WHERE deleted_at IS NOT NULL;

CREATE TABLE pqauth_users (
    id uuid PRIMARY KEY,
    kind text NOT NULL CHECK (kind = 'user'),
    email text,
    email_normalized text UNIQUE,
    email_verified_at timestamptz,
    name text,
    image_url text,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    FOREIGN KEY (id, kind) REFERENCES pqauth_principals (id, kind) ON DELETE CASCADE
);

-- The index of the composite foreign key (STO-14, STO-20).
CREATE INDEX pqauth_users_id_kind ON pqauth_users (id, kind);

CREATE TABLE pqauth_sessions (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES pqauth_users (id) ON DELETE CASCADE,
    token_digest bytea NOT NULL UNIQUE CHECK (octet_length(token_digest) = 32),
    created_at timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    idle_expires_at timestamptz NOT NULL,
    absolute_expires_at timestamptz NOT NULL,
    authenticated_at timestamptz NOT NULL,
    assurance smallint NOT NULL CHECK (assurance IN (1, 2)),
    fresh_assurance smallint NOT NULL CHECK (fresh_assurance IN (1, 2)),
    classical boolean NOT NULL,
    persistent boolean NOT NULL,
    ip inet,
    user_agent text
);

CREATE INDEX pqauth_sessions_user_id ON pqauth_sessions (user_id);

-- The primary key starts with session_id. Thus it is also the index of the foreign key.
CREATE TABLE pqauth_session_methods (
    session_id uuid NOT NULL REFERENCES pqauth_sessions (id) ON DELETE CASCADE,
    method text NOT NULL CHECK (
        method IN (
            'password', 'totp', 'recovery_code', 'email_code', 'email_link', 'provider', 'handoff',
            'passkey'
        )
    ),
    strength text NOT NULL CHECK (strength IN ('symmetric', 'post_quantum', 'classical')),
    at timestamptz NOT NULL,
    PRIMARY KEY (session_id, method)
);

CREATE TABLE pqauth_challenges (
    id uuid PRIMARY KEY,
    purpose text NOT NULL CHECK (
        purpose IN (
            'sign_in_pending', 'device_confirmation', 'password_reset', 'email_verification',
            'email_sign_in', 'email_change_verify', 'email_change_approve', 'oauth_state',
            'handoff', 'step_up', 'oauth_authorization_request', 'oauth_authorization_code',
            'oauth_logout_request', 'passkey_registration', 'passkey_sign_in',
            'passkey_second_factor', 'passkey_step_up', 'passkey_sign_up', 'id_token_sign_in'
        )
    ),
    user_id uuid REFERENCES pqauth_users (id) ON DELETE CASCADE,
    subject_digest bytea,
    secret_digest bytea UNIQUE,
    code_mac bytea,
    attempts bigint NOT NULL CHECK (attempts >= 0),
    max_attempts bigint NOT NULL CHECK (max_attempts >= 0),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    denied_after_sign_in boolean,
    -- True when a factor of the user changed after the sign-in started (TFA-5). The sign-in
    -- can then set no "skip second factor until" time.
    skip_refused boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL
);

CREATE INDEX pqauth_challenges_user_id ON pqauth_challenges (user_id);
CREATE INDEX pqauth_challenges_subject_digest ON pqauth_challenges (subject_digest);

CREATE TABLE pqauth_devices (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES pqauth_users (id) ON DELETE CASCADE,
    token_digest bytea NOT NULL UNIQUE CHECK (octet_length(token_digest) = 32),
    label text,
    ip inet,
    created_at timestamptz NOT NULL,
    last_used_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    skip_second_factor_until timestamptz
);

CREATE INDEX pqauth_devices_user_id ON pqauth_devices (user_id);

-- The flow row of a pending sign-in (STO-12). A deleted known device also deletes the
-- pending sign-in. Then the sign-in starts again, which is the safe direction.
CREATE TABLE pqauth_pending_sign_ins (
    challenge_id uuid PRIMARY KEY REFERENCES pqauth_challenges (id) ON DELETE CASCADE,
    first_method text NOT NULL CHECK (
        first_method IN (
            'password', 'totp', 'recovery_code', 'email_code', 'email_link', 'provider', 'passkey'
        )
    ),
    first_strength text NOT NULL CHECK (
        first_strength IN ('symmetric', 'post_quantum', 'classical')
    ),
    first_at timestamptz NOT NULL,
    persistent boolean NOT NULL,
    known_device_id uuid REFERENCES pqauth_devices (id) ON DELETE CASCADE,
    -- The identity at the provider that the sign-in used (SES-12). It has no foreign key,
    -- because its table belongs to a feature (STO-14).
    identity_id uuid,
    binding_digest bytea NOT NULL CHECK (octet_length(binding_digest) = 32),
    -- The factor kinds that can answer the challenge, in a fixed sequence (TFA-1).
    factors text NOT NULL CHECK (factors <> '')
);

CREATE INDEX pqauth_pending_sign_ins_known_device_id ON pqauth_pending_sign_ins (known_device_id);
