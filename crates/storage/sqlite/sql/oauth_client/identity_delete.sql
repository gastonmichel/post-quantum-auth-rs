-- Deletes an identity of a user that is not deleted (OAC-5, STO-19, STO-20). The scopes go
-- with it (STO-14). With the identifier of a different identity, the statement deletes the
-- row only if that identity of the same user exists. SQLite has one writer. Thus two
-- requests at the same time cannot delete the two last identities.
-- Parameters: ? the identity, ? the user, ? the other identity, or null,
-- ? the same other identity.
DELETE FROM pqauth_identities
WHERE id = ? AND user_id = ?
    AND EXISTS (
        SELECT 1 FROM pqauth_principals AS pr
        WHERE pr.id = pqauth_identities.user_id AND pr.deleted_at IS NULL
    )
    AND (
        ? IS NULL
        OR EXISTS (
            SELECT 1 FROM pqauth_identities AS other
            WHERE other.id = ? AND other.user_id = pqauth_identities.user_id
                AND other.id <> pqauth_identities.id
        )
    )
