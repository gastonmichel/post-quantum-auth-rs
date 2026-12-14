-- Writes the pending email change of a user (CRD-6, STO-12). The batch writes the
-- challenges of the two links first.
-- Parameters: $1 the user, $2 the new address, $3 its lowercase form, $4 the challenge of
-- the link to the new address, $5 the challenge of the link to the old address or NULL,
-- $6 the session of the request or NULL.
INSERT INTO pqauth_pending_email_changes (
    user_id, email, email_normalized, verify_challenge_id, approve_challenge_id, session_id
)
VALUES ($1, $2, $3, $4, $5, $6)
