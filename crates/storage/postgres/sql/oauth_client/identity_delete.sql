-- Deletes an identity of a user (OAC-5). The scopes go with it (STO-14). With the
-- identifier of a different identity, the statement deletes the row only if that identity
-- of the same user exists. The same batch locks the user row first.
-- Parameters: $1 the identity, $2 the user, $3 the other identity, or null.
DELETE FROM pqauth_identities
WHERE id = $1 AND user_id = $2
    AND (
        $3::uuid IS NULL
        OR EXISTS (
            SELECT 1 FROM pqauth_identities AS other
            WHERE other.id = $3 AND other.user_id = $2 AND other.id <> $1
        )
    )
