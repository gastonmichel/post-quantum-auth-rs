-- Lists the users that were deleted before a time, in the sequence of their identifiers
-- (STO-9, STO-19). The list starts after a cursor. Thus the maintenance call does not
-- select again a user that it could not purge. The partial index of the deleted
-- principals serves this statement (STO-14).
-- This statement reads deleted users. Thus it is in the list of exceptions.
-- Parameters: $1 the time, $2 the identifier of the cursor or null, $3 the maximum
-- count of rows.
SELECT pr.id
FROM pqauth_principals AS pr
WHERE pr.kind = 'user' AND pr.deleted_at < $1 AND ($2::uuid IS NULL OR pr.id > $2)
ORDER BY pr.id
LIMIT $3
