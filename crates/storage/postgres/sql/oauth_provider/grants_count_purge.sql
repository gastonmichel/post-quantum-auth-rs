-- Counts the grants that a purge of a user removes, with their scopes and their tokens (STO-2,
-- STO-19). The kernel statement user_count_purge.sql first finds the deleted user.
-- Parameters: $1 the user.
WITH grants AS (
    SELECT id FROM pqauth_oauth_grants WHERE user_id = $1
),
tokens AS (
    SELECT digest FROM pqauth_oauth_access_tokens WHERE grant_id IN (SELECT id FROM grants)
)
SELECT
    (SELECT count(*) FROM grants) AS "grants!",
    (
        SELECT count(*) FROM pqauth_oauth_grant_scopes
        WHERE grant_id IN (SELECT id FROM grants)
    ) AS "grant_scopes!",
    (
        SELECT count(*) FROM pqauth_oauth_refresh_tokens
        WHERE grant_id IN (SELECT id FROM grants)
    ) AS "refresh_tokens!",
    (SELECT count(*) FROM tokens) AS "access_tokens!",
    (
        SELECT count(*) FROM pqauth_oauth_access_token_scopes
        WHERE token_digest IN (SELECT digest FROM tokens)
    ) AS "access_token_scopes!"
