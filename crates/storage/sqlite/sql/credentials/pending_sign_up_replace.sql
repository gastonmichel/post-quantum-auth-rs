-- Writes the pending sign-up row of a challenge as the newest sign-up of the address
-- (CRD-4, STO-12). The batch of replace_pending_sign_up writes the challenge row first, in
-- the same transaction. If a concurrent batch wrote the newest row of the address first,
-- the unique constraint of newest_for aborts the batch, and no row stays (STO-3).
-- Parameters: ? the challenge, ? the address, ? its lowercase form, ? the name,
-- ? the invitation digest, ? the binding digest, ? the lowercase form of the address.
INSERT INTO pqauth_pending_sign_ups (
    challenge_id, email, email_normalized, name, invitation_digest, binding_digest, newest_for
)
VALUES (?, ?, ?, ?, ?, ?, ?)
