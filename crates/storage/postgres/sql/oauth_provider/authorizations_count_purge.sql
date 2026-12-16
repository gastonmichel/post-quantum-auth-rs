-- Counts the codes and the consents that a purge of a user removes, with their scopes (STO-2,
-- STO-19). The kernel statement user_count_purge.sql first finds the deleted user.
-- Parameters: $1 the user.
WITH codes AS (
    SELECT o.challenge_id
    FROM pqauth_oauth_authorization_codes AS o
    JOIN pqauth_challenges AS c ON c.id = o.challenge_id
    WHERE c.user_id = $1
),
consents AS (
    SELECT id FROM pqauth_oauth_consents WHERE user_id = $1
)
SELECT
    (SELECT count(*) FROM codes) AS "codes!",
    (
        SELECT count(*) FROM pqauth_oauth_authorization_code_scopes
        WHERE challenge_id IN (SELECT challenge_id FROM codes)
    ) AS "code_scopes!",
    (SELECT count(*) FROM consents) AS "consents!",
    (
        SELECT count(*) FROM pqauth_oauth_consent_scopes
        WHERE consent_id IN (SELECT id FROM consents)
    ) AS "consent_scopes!"
