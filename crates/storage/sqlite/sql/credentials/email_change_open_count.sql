-- Counts the links of an email change that no caller consumed (CRD-6). The change applies
-- when the count is 0.
-- Parameters: ? the challenge of the link to the new address, ? the challenge of the
-- link to the old address or NULL.
SELECT count(*) AS "open!: i64"
FROM pqauth_challenges
WHERE (id = ? OR id = ?) AND consumed_at IS NULL
