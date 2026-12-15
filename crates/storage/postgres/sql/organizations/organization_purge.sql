-- Purges a deleted organization: deletes its principal (STO-9, STO-19, STO-20). The foreign
-- keys delete each row that the organization owns (STO-14). A foreign key with ON DELETE
-- RESTRICT aborts the statement, and no row changes. The maintenance call gives the time. Thus
-- an organization that was restored and deleted again after the list stays.
-- This statement reads a deleted organization. Thus it is in the list of exceptions.
-- Parameters: $1 the organization, $2 the time before which it was deleted, or null.
DELETE FROM pqauth_principals
WHERE id = $1 AND kind = 'organization' AND deleted_at IS NOT NULL
    AND ($2::timestamptz IS NULL OR deleted_at < $2)
