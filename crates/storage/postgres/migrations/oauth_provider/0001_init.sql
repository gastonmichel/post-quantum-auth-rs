-- The tables of the OAuth provider: the clients, their URIs, scopes and resources, and the
-- resources with their scopes (OAP-11, STO-11). Also the authorization requests, the codes and
-- the consents, with their scopes (OAP-7), and the grants with their tokens (OAP-12).
-- Each foreign key names its delete action, and each foreign key column has an index
-- (STO-14).

-- One row for each client. The id is the client_id. A client is public if auth_method is
-- none, and only a public client has no secret. secret_digest is the digest of the secret. The
-- secret itself is not in the database (CRY-5). Each grant is one boolean column. token_format
-- and token_lifetime are null if the client uses the values of the resource. token_lifetime is
-- in seconds. updated_at is also the time of the last rotation of the secret.
CREATE TABLE pqauth_oauth_clients (
    id uuid PRIMARY KEY,
    name text NOT NULL CHECK (name <> ''),
    auth_method text NOT NULL
        CHECK (auth_method IN ('none', 'client_secret_basic', 'client_secret_post')),
    secret_digest bytea UNIQUE CHECK (octet_length(secret_digest) = 32),
    grant_authorization_code boolean NOT NULL,
    grant_refresh_token boolean NOT NULL,
    grant_client_credentials boolean NOT NULL,
    consent_policy text NOT NULL CHECK (consent_policy IN ('required', 'first_party')),
    subject_type text NOT NULL CHECK (subject_type IN ('public', 'pairwise')),
    token_format text CHECK (token_format IN ('jwt', 'opaque')),
    token_lifetime bigint CHECK (token_lifetime > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CHECK ((auth_method = 'none') = (secret_digest IS NULL))
);

-- The redirect URIs and the post-logout URIs of a client, one row for each URI (STO-11). The
-- primary key starts with client_id. Thus it is also the index of the foreign key.
CREATE TABLE pqauth_oauth_client_uris (
    client_id uuid NOT NULL REFERENCES pqauth_oauth_clients (id) ON DELETE CASCADE,
    kind text NOT NULL CHECK (kind IN ('redirect', 'post_logout')),
    uri text NOT NULL CHECK (uri <> ''),
    PRIMARY KEY (client_id, kind, uri)
);

-- The scopes that a client can request, one row for each scope (STO-11).
CREATE TABLE pqauth_oauth_client_scopes (
    client_id uuid NOT NULL REFERENCES pqauth_oauth_clients (id) ON DELETE CASCADE,
    scope text NOT NULL CHECK (scope <> ''),
    PRIMARY KEY (client_id, scope)
);

-- One row for each resource. identifier is the absolute URI of RFC 8707. token_lifetime is in
-- seconds, or null for the default.
CREATE TABLE pqauth_oauth_resources (
    id uuid PRIMARY KEY,
    identifier text NOT NULL UNIQUE CHECK (identifier <> ''),
    name text NOT NULL CHECK (name <> ''),
    token_format text NOT NULL CHECK (token_format IN ('jwt', 'opaque')),
    token_lifetime bigint CHECK (token_lifetime > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL
);

-- The scopes that a resource defines, one row for each scope (STO-11).
CREATE TABLE pqauth_oauth_resource_scopes (
    resource_id uuid NOT NULL REFERENCES pqauth_oauth_resources (id) ON DELETE CASCADE,
    scope text NOT NULL CHECK (scope <> ''),
    PRIMARY KEY (resource_id, scope)
);

-- The resources that a client can request, one row for each resource.
CREATE TABLE pqauth_oauth_client_resources (
    client_id uuid NOT NULL REFERENCES pqauth_oauth_clients (id) ON DELETE CASCADE,
    resource_id uuid NOT NULL REFERENCES pqauth_oauth_resources (id) ON DELETE CASCADE,
    PRIMARY KEY (client_id, resource_id)
);

CREATE INDEX pqauth_oauth_client_resources_resource_id
    ON pqauth_oauth_client_resources (resource_id);

-- The flow row of an authorization request (OAP-7, STO-12). resource_id is null for the issuer.
-- state and nonce are the values of the client, and they are null if the client gave none.
-- code_challenge is the PKCE challenge, a SHA-256 value. prompt has one of the four results of
-- the rules of OAP-7. max_age is in seconds. hint_subject is the sub of the ID token that the
-- client sent as a hint (OAP-14). binding_digest is the digest of the cookie. A deleted client
-- or resource deletes its requests.
CREATE TABLE pqauth_oauth_authorization_requests (
    challenge_id uuid PRIMARY KEY REFERENCES pqauth_challenges (id) ON DELETE CASCADE,
    client_id uuid NOT NULL REFERENCES pqauth_oauth_clients (id) ON DELETE CASCADE,
    redirect_uri text NOT NULL CHECK (redirect_uri <> ''),
    resource_id uuid REFERENCES pqauth_oauth_resources (id) ON DELETE CASCADE,
    state text,
    code_challenge bytea NOT NULL CHECK (octet_length(code_challenge) = 32),
    nonce text,
    prompt text CHECK (prompt IN ('none', 'login', 'consent', 'login consent')),
    max_age bigint CHECK (max_age >= 0),
    hint_subject text,
    binding_digest bytea NOT NULL CHECK (octet_length(binding_digest) = 32)
);

CREATE INDEX pqauth_oauth_authorization_requests_client_id
    ON pqauth_oauth_authorization_requests (client_id);
CREATE INDEX pqauth_oauth_authorization_requests_resource_id
    ON pqauth_oauth_authorization_requests (resource_id);

-- The scopes of an authorization request, one row for each scope (STO-11).
CREATE TABLE pqauth_oauth_authorization_request_scopes (
    challenge_id uuid NOT NULL
        REFERENCES pqauth_oauth_authorization_requests (challenge_id) ON DELETE CASCADE,
    scope text NOT NULL CHECK (scope <> ''),
    PRIMARY KEY (challenge_id, scope)
);

-- The flow row of an authorization code (OAP-7, STO-12). The digest of the code is secret_digest
-- of the challenge, and the user is user_id of the challenge. resource_id is null for the
-- issuer. authenticated_at is the time of the authentication of the session. A deleted session,
-- client or resource deletes its codes.
CREATE TABLE pqauth_oauth_authorization_codes (
    challenge_id uuid PRIMARY KEY REFERENCES pqauth_challenges (id) ON DELETE CASCADE,
    client_id uuid NOT NULL REFERENCES pqauth_oauth_clients (id) ON DELETE CASCADE,
    session_id uuid NOT NULL REFERENCES pqauth_sessions (id) ON DELETE CASCADE,
    redirect_uri text NOT NULL CHECK (redirect_uri <> ''),
    resource_id uuid REFERENCES pqauth_oauth_resources (id) ON DELETE CASCADE,
    code_challenge bytea NOT NULL CHECK (octet_length(code_challenge) = 32),
    nonce text,
    authenticated_at timestamptz NOT NULL
);

CREATE INDEX pqauth_oauth_authorization_codes_client_id
    ON pqauth_oauth_authorization_codes (client_id);
CREATE INDEX pqauth_oauth_authorization_codes_session_id
    ON pqauth_oauth_authorization_codes (session_id);
CREATE INDEX pqauth_oauth_authorization_codes_resource_id
    ON pqauth_oauth_authorization_codes (resource_id);

-- The scopes of an authorization code, one row for each scope (STO-11).
CREATE TABLE pqauth_oauth_authorization_code_scopes (
    challenge_id uuid NOT NULL
        REFERENCES pqauth_oauth_authorization_codes (challenge_id) ON DELETE CASCADE,
    scope text NOT NULL CHECK (scope <> ''),
    PRIMARY KEY (challenge_id, scope)
);

-- One row for each consent of a user (OAP-7). resource_id is null for the issuer. There is one
-- row for each user, client and resource, also for the issuer.
CREATE TABLE pqauth_oauth_consents (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES pqauth_users (id) ON DELETE CASCADE,
    client_id uuid NOT NULL REFERENCES pqauth_oauth_clients (id) ON DELETE CASCADE,
    resource_id uuid REFERENCES pqauth_oauth_resources (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    UNIQUE NULLS NOT DISTINCT (user_id, client_id, resource_id)
);

CREATE INDEX pqauth_oauth_consents_client_id ON pqauth_oauth_consents (client_id);
CREATE INDEX pqauth_oauth_consents_resource_id ON pqauth_oauth_consents (resource_id);

-- The scopes of a consent, one row for each scope (STO-11).
CREATE TABLE pqauth_oauth_consent_scopes (
    consent_id uuid NOT NULL REFERENCES pqauth_oauth_consents (id) ON DELETE CASCADE,
    scope text NOT NULL CHECK (scope <> ''),
    PRIMARY KEY (consent_id, scope)
);

-- One row for each code that a client exchanged (OAP-12). resource_id is null for the issuer.
-- session_id is null for a grant with the scope offline_access. code_id is the challenge of the
-- code. It is no foreign key, because maintenance deletes the challenge before the grant.
-- authenticated_at is the time of the authentication of the user. A deleted user, client,
-- resource or session deletes its grants.
CREATE TABLE pqauth_oauth_grants (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES pqauth_users (id) ON DELETE CASCADE,
    client_id uuid NOT NULL REFERENCES pqauth_oauth_clients (id) ON DELETE CASCADE,
    resource_id uuid REFERENCES pqauth_oauth_resources (id) ON DELETE CASCADE,
    session_id uuid REFERENCES pqauth_sessions (id) ON DELETE CASCADE,
    code_id uuid NOT NULL UNIQUE,
    authenticated_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL,
    revoked_at timestamptz
);

CREATE INDEX pqauth_oauth_grants_user_id ON pqauth_oauth_grants (user_id);
CREATE INDEX pqauth_oauth_grants_client_id ON pqauth_oauth_grants (client_id);
CREATE INDEX pqauth_oauth_grants_resource_id ON pqauth_oauth_grants (resource_id);
CREATE INDEX pqauth_oauth_grants_session_id ON pqauth_oauth_grants (session_id);
CREATE INDEX pqauth_oauth_grants_created_at ON pqauth_oauth_grants (created_at);

-- The scopes of a grant, one row for each scope (STO-11).
CREATE TABLE pqauth_oauth_grant_scopes (
    grant_id uuid NOT NULL REFERENCES pqauth_oauth_grants (id) ON DELETE CASCADE,
    scope text NOT NULL CHECK (scope <> ''),
    PRIMARY KEY (grant_id, scope)
);

-- One row for each refresh token (OAP-2, OAP-12). digest is the digest of the token. The token
-- itself is not in the database (CRY-5). used_at is the time of the first use. repeated_at is the
-- time of the repeated request in the grace window. successor_key_version is the root key version
-- of the successor (CRY-3). The table has no successor column, because the server derives it.
CREATE TABLE pqauth_oauth_refresh_tokens (
    digest bytea PRIMARY KEY CHECK (octet_length(digest) = 32),
    grant_id uuid NOT NULL REFERENCES pqauth_oauth_grants (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    repeated_at timestamptz,
    successor_key_version bigint CHECK (successor_key_version >= 0),
    CHECK ((used_at IS NULL) = (successor_key_version IS NULL)),
    CHECK (repeated_at IS NULL OR used_at IS NOT NULL)
);

CREATE INDEX pqauth_oauth_refresh_tokens_grant_id ON pqauth_oauth_refresh_tokens (grant_id);
CREATE INDEX pqauth_oauth_refresh_tokens_expires_at ON pqauth_oauth_refresh_tokens (expires_at);
CREATE INDEX pqauth_oauth_refresh_tokens_successor_key_version
    ON pqauth_oauth_refresh_tokens (successor_key_version);

-- One row for each opaque access token (OAP-12). digest is the digest of the token. grant_id is
-- null for a token of the client credentials grant. resource_id is null for the issuer. A JWT
-- access token has no row.
CREATE TABLE pqauth_oauth_access_tokens (
    digest bytea PRIMARY KEY CHECK (octet_length(digest) = 32),
    client_id uuid NOT NULL REFERENCES pqauth_oauth_clients (id) ON DELETE CASCADE,
    grant_id uuid REFERENCES pqauth_oauth_grants (id) ON DELETE CASCADE,
    resource_id uuid REFERENCES pqauth_oauth_resources (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL
);

CREATE INDEX pqauth_oauth_access_tokens_client_id ON pqauth_oauth_access_tokens (client_id);
CREATE INDEX pqauth_oauth_access_tokens_grant_id ON pqauth_oauth_access_tokens (grant_id);
CREATE INDEX pqauth_oauth_access_tokens_resource_id ON pqauth_oauth_access_tokens (resource_id);
CREATE INDEX pqauth_oauth_access_tokens_expires_at ON pqauth_oauth_access_tokens (expires_at);

-- The scopes of an opaque access token, one row for each scope (STO-11).
CREATE TABLE pqauth_oauth_access_token_scopes (
    token_digest bytea NOT NULL
        REFERENCES pqauth_oauth_access_tokens (digest) ON DELETE CASCADE,
    scope text NOT NULL CHECK (scope <> ''),
    PRIMARY KEY (token_digest, scope)
);

-- The flow row of a logout request (OAP-14, STO-12). The challenge has no user. has_hint tells
-- if the client sent an ID token as a hint. session_id is the session that the hint names, and
-- it is null if the hint names no session or if the session ended. state is the value of the
-- client. binding_digest is the digest of the cookie. A deleted client deletes its requests.
CREATE TABLE pqauth_oauth_logout_requests (
    challenge_id uuid PRIMARY KEY REFERENCES pqauth_challenges (id) ON DELETE CASCADE,
    has_hint boolean NOT NULL,
    session_id uuid REFERENCES pqauth_sessions (id) ON DELETE SET NULL,
    client_id uuid REFERENCES pqauth_oauth_clients (id) ON DELETE CASCADE,
    post_logout_redirect_uri text CHECK (post_logout_redirect_uri <> ''),
    state text,
    binding_digest bytea NOT NULL CHECK (octet_length(binding_digest) = 32),
    CHECK (session_id IS NULL OR has_hint),
    CHECK (post_logout_redirect_uri IS NULL OR client_id IS NOT NULL)
);

CREATE INDEX pqauth_oauth_logout_requests_session_id
    ON pqauth_oauth_logout_requests (session_id);
CREATE INDEX pqauth_oauth_logout_requests_client_id
    ON pqauth_oauth_logout_requests (client_id);
