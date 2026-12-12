-- The fixture of the conformance suite: writes a user row with no repository function (STO-20).
-- Parameters: $1 the identifier, $2 the time of creation.
INSERT INTO pqauth_users (id, kind, created_at, updated_at) VALUES ($1, 'user', $2, $2)
