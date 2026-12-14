-- Writes the pending email change of a user (CRD-6, STO-12). The batch writes the
-- challenges of the two links first.
-- Parameters: ? the user, ? the new address, ? its lowercase form, ? the challenge of
-- the link to the new address, ? the challenge of the link to the old address or NULL,
-- ? the session of the request or NULL.
INSERT INTO pqauth_pending_email_changes (
    user_id, email, email_normalized, verify_challenge_id, approve_challenge_id, session_id
)
VALUES (?, ?, ?, ?, ?, ?)
