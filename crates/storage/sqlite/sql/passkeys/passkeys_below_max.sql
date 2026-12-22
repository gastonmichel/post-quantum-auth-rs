-- Gives a row if the user has fewer passkeys than the maximum (PKY-4). The batch has the
-- write lock of the database. Thus the count stays correct until the commit.
-- Parameters: ? the user, ? the maximum count of passkeys.
SELECT 1 AS "below!: i64"
WHERE (SELECT count(*) FROM pqauth_passkeys WHERE user_id = ?) < ?
