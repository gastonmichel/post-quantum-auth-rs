-- Writes the identity of an explicit link, only if the session of the user exists and the
-- user is not deleted (OAC-5, STO-19, STO-20). A duplicate pair of provider and subject is
-- a constraint error. The statement locks the principal row, the user row and the session
-- row with FOR SHARE, in this sequence. Thus a delete of the user or of the session waits
-- for this batch, or this statement waits for the delete and then writes no row.
-- Parameters: $1 the identifier, $2 the user, $3 the provider, $4 the subject,
-- $5 the address, $6 email_verified, $7 the sealed access token, $8 the sealed refresh
-- token, $9 their key version, $10 the expiry of the access token, $11 created_at,
-- $12 updated_at, $13 the session.
WITH owner AS (
    SELECT pr.id
    FROM pqauth_principals AS pr
    JOIN pqauth_users AS u ON u.id = pr.id
    JOIN pqauth_sessions AS s ON s.user_id = u.id
    WHERE pr.id = $2 AND s.id = $13 AND pr.deleted_at IS NULL
    FOR SHARE OF pr, u, s
)
INSERT INTO pqauth_identities (
    id, user_id, provider, subject, email, email_verified, access_token_sealed,
    refresh_token_sealed, sealed_key_version, access_expires_at, created_at, updated_at
)
SELECT $1, owner.id, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12
FROM owner
