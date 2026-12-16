-- The tables of the OAuth provider: the clients, their URIs, scopes and resources, and the
-- resources with their scopes (OAP-11, STO-11).
-- Each table is STRICT (STO-13).
-- Each foreign key names its delete action, and each foreign key column has an index
-- (STO-14).

-- One row for each client. The id is the client_id. A client is public if auth_method is
-- none, and only a public client has no secret. secret_digest is the digest of the secret. The
-- secret itself is not in the database (CRY-5). Each grant is one boolean column. token_format
-- and token_lifetime are null if the client uses the values of the resource. token_lifetime is
-- in seconds. updated_at is also the time of the last rotation of the secret.
CREATE TABLE pqauth_oauth_clients (
    id TEXT PRIMARY KEY CHECK (length(id) = 36),
    name TEXT NOT NULL CHECK (name <> ''),
    auth_method TEXT NOT NULL
        CHECK (auth_method IN ('none', 'client_secret_basic', 'client_secret_post')),
    secret_digest BLOB UNIQUE CHECK (length(secret_digest) = 32),
    grant_authorization_code INTEGER NOT NULL CHECK (grant_authorization_code IN (0, 1)),
    grant_refresh_token INTEGER NOT NULL CHECK (grant_refresh_token IN (0, 1)),
    grant_client_credentials INTEGER NOT NULL CHECK (grant_client_credentials IN (0, 1)),
    consent_policy TEXT NOT NULL CHECK (consent_policy IN ('required', 'first_party')),
    subject_type TEXT NOT NULL CHECK (subject_type IN ('public', 'pairwise')),
    token_format TEXT CHECK (token_format IN ('jwt', 'opaque')),
    token_lifetime INTEGER CHECK (token_lifetime > 0),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    CHECK ((auth_method = 'none') = (secret_digest IS NULL))
) STRICT;

-- The redirect URIs and the post-logout URIs of a client, one row for each URI (STO-11). The
-- primary key starts with client_id. Thus it is also the index of the foreign key.
CREATE TABLE pqauth_oauth_client_uris (
    client_id TEXT NOT NULL REFERENCES pqauth_oauth_clients (id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('redirect', 'post_logout')),
    uri TEXT NOT NULL CHECK (uri <> ''),
    PRIMARY KEY (client_id, kind, uri)
) STRICT;

-- The scopes that a client can request, one row for each scope (STO-11).
CREATE TABLE pqauth_oauth_client_scopes (
    client_id TEXT NOT NULL REFERENCES pqauth_oauth_clients (id) ON DELETE CASCADE,
    scope TEXT NOT NULL CHECK (scope <> ''),
    PRIMARY KEY (client_id, scope)
) STRICT;

-- One row for each resource. identifier is the absolute URI of RFC 8707. token_lifetime is in
-- seconds, or null for the default.
CREATE TABLE pqauth_oauth_resources (
    id TEXT PRIMARY KEY CHECK (length(id) = 36),
    identifier TEXT NOT NULL UNIQUE CHECK (identifier <> ''),
    name TEXT NOT NULL CHECK (name <> ''),
    token_format TEXT NOT NULL CHECK (token_format IN ('jwt', 'opaque')),
    token_lifetime INTEGER CHECK (token_lifetime > 0),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;

-- The scopes that a resource defines, one row for each scope (STO-11).
CREATE TABLE pqauth_oauth_resource_scopes (
    resource_id TEXT NOT NULL REFERENCES pqauth_oauth_resources (id) ON DELETE CASCADE,
    scope TEXT NOT NULL CHECK (scope <> ''),
    PRIMARY KEY (resource_id, scope)
) STRICT;

-- The resources that a client can request, one row for each resource.
CREATE TABLE pqauth_oauth_client_resources (
    client_id TEXT NOT NULL REFERENCES pqauth_oauth_clients (id) ON DELETE CASCADE,
    resource_id TEXT NOT NULL REFERENCES pqauth_oauth_resources (id) ON DELETE CASCADE,
    PRIMARY KEY (client_id, resource_id)
) STRICT;

CREATE INDEX pqauth_oauth_client_resources_resource_id
    ON pqauth_oauth_client_resources (resource_id);
