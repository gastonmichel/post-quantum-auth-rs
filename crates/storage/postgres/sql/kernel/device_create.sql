-- Writes a new known device (SES-10).
-- The insert writes no row if the principal of the user has the mark of a soft delete
-- (STO-19). The statement locks the principal row with FOR SHARE. The delete batch
-- updates the principal row first. Thus one of the two waits for the other. An unknown
-- user goes to the insert, and the foreign key refuses it (STO-14).
-- Parameters: $1 the identifier, $2 the user, $3 the token digest, $4 the label,
-- $5 the client address as text, $6 the time of creation, $7 the time of the last use,
-- $8 the expiry, $9 the "skip second factor until" time.
WITH principal AS (
    SELECT deleted_at IS NULL AS active FROM pqauth_principals WHERE id = $2 FOR SHARE
)
INSERT INTO pqauth_devices (
    id, user_id, token_digest, label, ip, created_at, last_used_at, expires_at,
    skip_second_factor_until
)
SELECT $1, $2, $3, $4, $5::text::inet, $6, $7, $8, $9
WHERE (SELECT active FROM principal) IS NOT FALSE
