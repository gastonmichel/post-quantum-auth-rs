-- Deletes a passkey of a user that is not deleted, only if the user has a different passkey of
-- any algorithm (PKY-12, PKY-14, STO-19). Thus the last passkey stays as a second factor.
-- SQLite runs one write at a time. Thus of two deletions of the last two passkeys, the second
-- one sees the result of the first one. The transports go with the passkey (STO-14).
-- Parameters: ? the passkey, ? the user.
DELETE FROM pqauth_passkeys
WHERE id = ? AND user_id = ?
    AND EXISTS (
        SELECT 1 FROM pqauth_principals AS pr
        WHERE pr.id = pqauth_passkeys.user_id AND pr.deleted_at IS NULL
    )
    AND EXISTS (
        SELECT 1 FROM pqauth_passkeys AS other
        WHERE other.user_id = pqauth_passkeys.user_id
            AND other.id <> pqauth_passkeys.id
    )
