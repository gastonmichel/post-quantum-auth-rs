-- The tables of the passwordless feature: the flow row of an email sign-in that waits for
-- its link or its code (PWL-1, PWL-2, PWL-3, CRY-7, STO-12), the flow row of a handoff
-- code (PWL-7), the flow row of a step-up link (SES-5), and the email code as a second
-- factor (TFA-6). Each foreign key names its delete action (STO-14). The primary key or the
-- unique constraint is also the index of the foreign key.

-- The flow row of an email sign-in (STO-12). The challenge row holds the digest of the
-- link token and the MAC of the code (CRY-7). code_key_version is the root key version of
-- that MAC, or null when the sign-in has no code (PWL-2). binding_digest is the digest of
-- the secret that binds the sign-in to its browser (PWL-2, API-7). name is the display
-- name of a new user (PWL-3).
-- newest_for is the lowercase address while the row is the newest sign-in of the address,
-- else null. Its unique constraint lets one row of each address be the newest. Thus of two
-- requests at the same time, one batch fails, and one challenge stays active (PWL-1, STO-3).
CREATE TABLE pqauth_pending_email_sign_ins (
    challenge_id uuid PRIMARY KEY REFERENCES pqauth_challenges (id) ON DELETE CASCADE,
    email text NOT NULL,
    email_normalized text NOT NULL,
    name text,
    persistent boolean NOT NULL,
    binding_digest bytea NOT NULL CHECK (octet_length(binding_digest) = 32),
    code_key_version bigint CHECK (code_key_version >= 0),
    newest_for text UNIQUE
);

-- A new request for an address ends the earlier challenges of that address (PWL-1).
CREATE INDEX pqauth_pending_email_sign_ins_email_normalized
    ON pqauth_pending_email_sign_ins (email_normalized);

-- The flow row of a handoff code (PWL-7, STO-12). The challenge row holds the digest of the
-- code. session_id is the source session. Its unique constraint lets one session have one
-- code. code_challenge is the PKCE challenge of the receiver, as the 32 bytes of SHA-256.
CREATE TABLE pqauth_handoffs (
    challenge_id uuid PRIMARY KEY REFERENCES pqauth_challenges (id) ON DELETE CASCADE,
    session_id uuid NOT NULL UNIQUE REFERENCES pqauth_sessions (id) ON DELETE CASCADE,
    code_challenge bytea NOT NULL CHECK (octet_length(code_challenge) = 32)
);

-- The flow row of a step-up link (SES-5, STO-12). The challenge row holds the digest of the
-- link token. session_id is the session that asked for the link. Its unique constraint lets
-- one session have one link.
CREATE TABLE pqauth_pending_step_ups (
    challenge_id uuid PRIMARY KEY REFERENCES pqauth_challenges (id) ON DELETE CASCADE,
    session_id uuid NOT NULL UNIQUE REFERENCES pqauth_sessions (id) ON DELETE CASCADE
);

-- The email code as a second factor (TFA-6, STO-12). The challenge is the pending sign-in, or
-- the step-up of the session session_id. session_id is null for a sign-in. Its unique
-- constraint lets one session have one code. email_normalized is the address that got the
-- code. code_mac is the MAC of the code, and code_key_version is its root key version (CRY-7).
CREATE TABLE pqauth_second_factor_codes (
    challenge_id uuid PRIMARY KEY REFERENCES pqauth_challenges (id) ON DELETE CASCADE,
    session_id uuid UNIQUE REFERENCES pqauth_sessions (id) ON DELETE CASCADE,
    email_normalized text NOT NULL,
    code_mac bytea NOT NULL CHECK (octet_length(code_mac) = 32),
    code_key_version bigint NOT NULL CHECK (code_key_version >= 0),
    expires_at timestamptz NOT NULL
);
