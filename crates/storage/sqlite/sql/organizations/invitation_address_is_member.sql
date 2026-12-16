-- Tells if an address is the verified address of an active member, in the batch of a
-- creation (ORG-3, STO-19).
-- Parameters: ? the organization, ? the lowercase form of the address.
SELECT EXISTS (
    SELECT 1 FROM pqauth_users AS u
    JOIN pqauth_memberships AS m ON m.user_id = u.id
    JOIN pqauth_principals AS op ON op.id = m.organization_id
    JOIN pqauth_principals AS up ON up.id = u.id
    WHERE m.organization_id = ? AND u.email_normalized = ?
        AND u.email_verified_at IS NOT NULL
        AND op.deleted_at IS NULL AND up.deleted_at IS NULL
) AS "member!: i64"
