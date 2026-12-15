-- The tables of the sign-in with an OAuth 2 provider: the identities of a user, their
-- scopes, the flow row of an authorization request, and its scopes (OAC-1, OAC-5, OAC-6,
-- STO-11, STO-12).
-- Each table is STRICT (STO-13). Each foreign key names its delete action, and each
-- foreign key column has an index (STO-14).

-- An identity of a user at a provider (OAC-5). The pair of provider and subject is unique:
-- one person at a provider belongs to one user. email is the address at the provider, and
-- email_verified tells if the provider stated that it is verified.
-- access_token_sealed and refresh_token_sealed are sealed under seal/oauth-tokens. The
-- associated data is id and the name of the column (OAC-6, CRY-6). Both have the root key
-- version sealed_key_version, with an index (CRY-3). The columns are null when the server
-- does not store the tokens.
-- refresh_lease_until is the end of the claim of one refresh (OAC-6).
CREATE TABLE pqauth_identities (
    id TEXT PRIMARY KEY CHECK (length(id) = 36),
    user_id TEXT NOT NULL REFERENCES pqauth_users (id) ON DELETE CASCADE,
    provider TEXT NOT NULL CHECK (provider <> ''),
    subject TEXT NOT NULL CHECK (subject <> ''),
    email TEXT,
    email_verified INTEGER NOT NULL CHECK (email_verified IN (0, 1)),
    access_token_sealed BLOB,
    refresh_token_sealed BLOB,
    sealed_key_version INTEGER CHECK (sealed_key_version >= 0),
    access_expires_at INTEGER,
    refresh_lease_until INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    UNIQUE (provider, subject),
    CHECK ((access_token_sealed IS NULL) = (sealed_key_version IS NULL)),
    CHECK (
        access_token_sealed IS NOT NULL
        OR (refresh_token_sealed IS NULL AND access_expires_at IS NULL)
    )
) STRICT;

CREATE INDEX pqauth_identities_user_id ON pqauth_identities (user_id);
CREATE INDEX pqauth_identities_sealed_key_version ON pqauth_identities (sealed_key_version);

-- The scopes that the provider granted, one row for each scope (STO-11). The primary key
-- starts with identity_id. Thus it is also the index of the foreign key.
CREATE TABLE pqauth_identity_scopes (
    identity_id TEXT NOT NULL REFERENCES pqauth_identities (id) ON DELETE CASCADE,
    scope TEXT NOT NULL CHECK (scope <> ''),
    PRIMARY KEY (identity_id, scope)
) STRICT;

-- The flow row of an authorization request (OAC-1, STO-12). The digest of the state is
-- secret_digest of the challenge. verifier_sealed is the PKCE verifier, sealed under
-- seal/oauth-tokens. The associated data is the challenge and the name of the column
-- (CRY-6). binding_digest is the digest of the flow cookie. user_id and session_id are the
-- user and the session that started a link (OAC-5). They are null for a sign-in. A step-up
-- has only session_id, the session that asked for it (SES-5). A deleted session deletes its
-- link flow and its step-up flow.
CREATE TABLE pqauth_oauth_states (
    challenge_id TEXT PRIMARY KEY REFERENCES pqauth_challenges (id) ON DELETE CASCADE,
    provider TEXT NOT NULL CHECK (provider <> ''),
    verifier_sealed BLOB NOT NULL,
    sealed_key_version INTEGER NOT NULL CHECK (sealed_key_version >= 0),
    binding_digest BLOB NOT NULL CHECK (length(binding_digest) = 32),
    redirect_to TEXT NOT NULL,
    error_redirect_to TEXT NOT NULL,
    user_id TEXT REFERENCES pqauth_users (id) ON DELETE CASCADE,
    session_id TEXT REFERENCES pqauth_sessions (id) ON DELETE CASCADE,
    CHECK (user_id IS NULL OR session_id IS NOT NULL)
) STRICT;

CREATE INDEX pqauth_oauth_states_user_id ON pqauth_oauth_states (user_id);
CREATE INDEX pqauth_oauth_states_session_id ON pqauth_oauth_states (session_id);
CREATE INDEX pqauth_oauth_states_sealed_key_version ON pqauth_oauth_states (sealed_key_version);

-- The scopes of the authorization request, one row for each scope (STO-11, STO-12). They are
-- the granted scopes when the provider gives no list (OAC-6). The primary key starts with
-- challenge_id. Thus it is also the index of the foreign key.
CREATE TABLE pqauth_oauth_state_scopes (
    challenge_id TEXT NOT NULL REFERENCES pqauth_oauth_states (challenge_id) ON DELETE CASCADE,
    scope TEXT NOT NULL CHECK (scope <> ''),
    PRIMARY KEY (challenge_id, scope)
) STRICT;
