-- Counts the links of an email change that no caller consumed (CRD-6). The change applies
-- when the count is 0.
-- Parameters: $1 the challenge of the link to the new address, $2 the challenge of the
-- link to the old address or NULL.
SELECT count(*) AS "open!"
FROM pqauth_challenges
WHERE (id = $1 OR id = $2) AND consumed_at IS NULL
