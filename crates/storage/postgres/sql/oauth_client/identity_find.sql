-- Finds the identity of a subject at a provider (OAC-5, STO-15). An identity of a deleted
-- user does not come back (STO-19, STO-20).
-- Parameters: $1 the provider, $2 the subject.
SELECT
    i.id, i.user_id, i.provider, i.subject, i.email, i.email_verified,
    i.access_token_sealed, i.refresh_token_sealed, i.access_expires_at,
    i.created_at, i.updated_at
FROM pqauth_identities AS i
JOIN pqauth_principals AS pr ON pr.id = i.user_id
WHERE i.provider = $1 AND i.subject = $2 AND pr.deleted_at IS NULL
