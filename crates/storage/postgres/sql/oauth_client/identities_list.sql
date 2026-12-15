-- Lists the identities of a user with their scopes, one row for each scope, with one join
-- (OAC-5, STO-15). An identity with no scope gives one row with a null scope. The
-- first-linked identity is first. An identity of a deleted user does not come back (STO-19,
-- STO-20).
-- Parameters: $1 the user.
SELECT
    i.id, i.user_id, i.provider, i.subject, i.email, i.email_verified,
    i.access_token_sealed, i.refresh_token_sealed, i.access_expires_at,
    i.created_at, i.updated_at, s.scope AS "scope?"
FROM pqauth_identities AS i
JOIN pqauth_principals AS pr ON pr.id = i.user_id
LEFT JOIN pqauth_identity_scopes AS s ON s.identity_id = i.id
WHERE i.user_id = $1 AND pr.deleted_at IS NULL
ORDER BY i.created_at, i.id, s.scope COLLATE "C"
