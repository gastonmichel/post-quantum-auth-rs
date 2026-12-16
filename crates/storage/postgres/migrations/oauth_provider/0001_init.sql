-- The tables of the OAuth provider: the clients, their URIs, scopes and resources, and the
-- resources with their scopes (OAP-11, STO-11).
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
