-- Writes a new known device (SES-10).
-- The insert writes no row if the principal of the user has the mark of a soft delete
-- (STO-19). One statement holds the write lock of the database. Thus the delete batch
-- cannot run between the read of the mark and the insert. An unknown user goes to the
-- insert, and the foreign key refuses it (STO-14).
-- Parameters: ? the identifier, ? the user, ? the token digest, ? the label,
-- ? the client address as text, ? the time of creation, ? the time of the last use,
-- ? the expiry, ? the "skip second factor until" time, ? the user again.
INSERT INTO pqauth_devices (
    id, user_id, token_digest, label, ip, created_at, last_used_at, expires_at,
    skip_second_factor_until
)
SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?
WHERE (SELECT deleted_at IS NULL FROM pqauth_principals WHERE id = ?) IS NOT FALSE
